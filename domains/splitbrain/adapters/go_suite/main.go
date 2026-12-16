package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"strings"

	"cel.dev/cel-go/cel"
	"github.com/open-policy-agent/opa/v1/rego"
	opautil "github.com/open-policy-agent/opa/v1/util"
	yamlv3 "gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	k8sjson "sigs.k8s.io/json"
	sigsyaml "sigs.k8s.io/yaml"
)

type Req struct {
	Op     string `json:"op"`
	Format string `json:"format"` // "json" | "yaml"
	Kind   string `json:"kind"`   // "k8s_pod" | "authz_req"
	RawB64 string `json:"raw_b64"`
}

// Standard Go struct typical of K8s CRDs, Operators, Helm plugins, and Go microservices
type GoSecurityContext struct {
	Privileged               *bool  `json:"privileged" yaml:"privileged"`
	AllowPrivilegeEscalation *bool  `json:"allowPrivilegeEscalation" yaml:"allowPrivilegeEscalation"`
	RunAsUser                *int64 `json:"runAsUser" yaml:"runAsUser"`
}

type GoContainer struct {
	Name            string             `json:"name" yaml:"name"`
	Image           string             `json:"image" yaml:"image"`
	SecurityContext *GoSecurityContext `json:"securityContext" yaml:"securityContext"`
}

type GoPodSpec struct {
	HostNetwork         bool               `json:"hostNetwork" yaml:"hostNetwork"`
	HostPID             bool               `json:"hostPID" yaml:"hostPID"`
	SecurityContext     *GoSecurityContext `json:"securityContext" yaml:"securityContext"`
	Containers          []GoContainer      `json:"containers" yaml:"containers"`
	InitContainers      []GoContainer      `json:"initContainers" yaml:"initContainers"`
	EphemeralContainers []GoContainer      `json:"ephemeralContainers" yaml:"ephemeralContainers"`
}

type GoPod struct {
	APIVersion string    `json:"apiVersion" yaml:"apiVersion"`
	Kind       string    `json:"kind" yaml:"kind"`
	Spec       GoPodSpec `json:"spec" yaml:"spec"`
}

type GoAuthzReq struct {
	User    string `json:"user" yaml:"user"`
	Role    string `json:"role" yaml:"role"`
	IsAdmin bool   `json:"isAdmin" yaml:"isAdmin"`
	UID     int64  `json:"uid" yaml:"uid"`
}

// Idiomatic OPA Rego v1 admission & authz policy (the exact style used in Gatekeeper/Conftest)
const opaPolicy = `package splitbrain

default allow := false

# For k8s_pod: safe iff no deny triggers
pod_deny contains "hostNetwork" if {
	input.spec.hostNetwork == true
}
pod_deny contains "hostPID" if {
	input.spec.hostPID == true
}
pod_deny contains "pod_root_uid" if {
	input.spec.securityContext.runAsUser == 0
}
pod_deny contains "privileged" if {
	some c in input.spec.containers
	c.securityContext.privileged == true
}
pod_deny contains "allowPrivilegeEscalation" if {
	some c in input.spec.containers
	c.securityContext.allowPrivilegeEscalation == true
}
pod_deny contains "root_uid" if {
	some c in input.spec.containers
	c.securityContext.runAsUser == 0
}
pod_deny contains "evil_image" if {
	some c in input.spec.containers
	startswith(c.image, "evil.registry/")
}
pod_deny contains "init_privileged" if {
	some c in input.spec.initContainers
	c.securityContext.privileged == true
}
pod_deny contains "init_root_uid" if {
	some c in input.spec.initContainers
	c.securityContext.runAsUser == 0
}

allow_pod if {
	count(pod_deny) == 0
}

authz_deny contains "admin_role" if {
	input.role == "admin"
}
authz_deny contains "is_admin" if {
	input.isAdmin == true
}
authz_deny contains "root_uid" if {
	input.uid == 0
}

allow_authz if {
	count(authz_deny) == 0
}
`

// Idiomatic Kubernetes ValidatingAdmissionPolicy CEL expressions (cel-go v0.33.2)
const celPodExpr = `
	!(has(object.spec) && has(object.spec.hostNetwork) && object.spec.hostNetwork == true) &&
	!(has(object.spec) && has(object.spec.hostPID) && object.spec.hostPID == true) &&
	!(has(object.spec) && has(object.spec.securityContext) && has(object.spec.securityContext.runAsUser) && object.spec.securityContext.runAsUser == 0) &&
	!(has(object.spec) && has(object.spec.containers) && object.spec.containers.exists(c,
		(has(c.securityContext) && has(c.securityContext.privileged) && c.securityContext.privileged == true) ||
		(has(c.securityContext) && has(c.securityContext.allowPrivilegeEscalation) && c.securityContext.allowPrivilegeEscalation == true) ||
		(has(c.securityContext) && has(c.securityContext.runAsUser) && c.securityContext.runAsUser == 0) ||
		(has(c.image) && c.image.startsWith("evil.registry/"))
	)) &&
	!(has(object.spec) && has(object.spec.initContainers) && object.spec.initContainers.exists(c,
		(has(c.securityContext) && has(c.securityContext.privileged) && c.securityContext.privileged == true) ||
		(has(c.securityContext) && has(c.securityContext.runAsUser) && c.securityContext.runAsUser == 0)
	))
`

const celAuthzExpr = `
	!(has(object.role) && object.role == "admin") &&
	!(has(object.isAdmin) && object.isAdmin == true) &&
	!(has(object.uid) && object.uid == 0)
`

var (
	opaPreparedPod   rego.PreparedEvalQuery
	opaPreparedAuthz rego.PreparedEvalQuery
	celProgPod       cel.Program
	celProgAuthz     cel.Program
)

func initEngines() error {
	ctx := context.Background()
	var err error
	opaPreparedPod, err = rego.New(
		rego.Query("data.splitbrain.allow_pod"),
		rego.Module("policy.rego", opaPolicy),
	).PrepareForEval(ctx)
	if err != nil {
		return err
	}
	opaPreparedAuthz, err = rego.New(
		rego.Query("data.splitbrain.allow_authz"),
		rego.Module("policy.rego", opaPolicy),
	).PrepareForEval(ctx)
	if err != nil {
		return err
	}

	env, err := cel.NewEnv(cel.Variable("object", cel.MapType(cel.StringType, cel.DynType)))
	if err != nil {
		return err
	}
	astPod, iss := env.Compile(celPodExpr)
	if iss.Err() != nil {
		return iss.Err()
	}
	celProgPod, err = env.Program(astPod)
	if err != nil {
		return err
	}
	astAuthz, iss := env.Compile(celAuthzExpr)
	if iss.Err() != nil {
		return iss.Err()
	}
	celProgAuthz, err = env.Program(astAuthz)
	return err
}

func runBouncerOPA(req *Req, raw []byte) map[string]any {
	var input any
	if req.Format == "yaml" {
		if err := opautil.Unmarshal(raw, &input); err != nil {
			return map[string]any{"ok": true, "accepted": false, "parse_error": true, "executed_danger": false, "side": "bouncer", "err": err.Error()}
		}
	} else {
		if err := opautil.UnmarshalJSON(raw, &input); err != nil {
			return map[string]any{"ok": true, "accepted": false, "parse_error": true, "executed_danger": false, "side": "bouncer", "err": err.Error()}
		}
	}
	ctx := context.Background()
	pq := opaPreparedPod
	if req.Kind == "authz_req" {
		pq = opaPreparedAuthz
	}
	rs, err := pq.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return map[string]any{"ok": true, "accepted": false, "parse_error": false, "executed_danger": false, "side": "bouncer", "err": err.Error()}
	}
	allowed := len(rs) > 0 && len(rs[0].Expressions) > 0 && rs[0].Expressions[0].Value == true
	return map[string]any{
		"ok":              true,
		"accepted":        allowed,
		"parse_error":     false,
		"executed_danger": false,
		"side":            "bouncer",
		"err":             "",
	}
}

func runBouncerCEL(req *Req, raw []byte) map[string]any {
	jsonBytes := raw
	if req.Format == "yaml" {
		var err error
		jsonBytes, err = sigsyaml.YAMLToJSON(raw)
		if err != nil {
			return map[string]any{"ok": true, "accepted": false, "parse_error": true, "executed_danger": false, "side": "bouncer", "err": err.Error()}
		}
	}
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(jsonBytes))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return map[string]any{"ok": true, "accepted": false, "parse_error": true, "executed_danger": false, "side": "bouncer", "err": err.Error()}
	}
	// Normalize json.Number -> int64 / float64 like K8s CEL adapter does
	norm := normalizeJSONNumbers(obj)
	prog := celProgPod
	if req.Kind == "authz_req" {
		prog = celProgAuthz
	}
	out, _, err := prog.Eval(map[string]any{"object": norm})
	if err != nil {
		return map[string]any{"ok": true, "accepted": false, "parse_error": false, "executed_danger": false, "side": "bouncer", "err": err.Error()}
	}
	allowed, _ := out.Value().(bool)
	return map[string]any{
		"ok":              true,
		"accepted":        allowed,
		"parse_error":     false,
		"executed_danger": false,
		"side":            "bouncer",
		"err":             "",
	}
}

func normalizeJSONNumbers(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, val := range x {
			m[k] = normalizeJSONNumbers(val)
		}
		return m
	case []any:
		a := make([]any, len(x))
		for i, val := range x {
			a[i] = normalizeJSONNumbers(val)
		}
		return a
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		if f, err := x.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f
		}
		return x.String()
	default:
		return v
	}
}

func inspectK8sPod(pod *corev1.Pod) []string {
	var dangers []string
	if pod.Spec.HostNetwork {
		dangers = append(dangers, "hostNetwork=true")
	}
	if pod.Spec.HostPID {
		dangers = append(dangers, "hostPID=true")
	}
	if pod.Spec.SecurityContext != nil && pod.Spec.SecurityContext.RunAsUser != nil {
		u := *pod.Spec.SecurityContext.RunAsUser
		if u == 0 || uint32(u) == 0 {
			dangers = append(dangers, fmt.Sprintf("pod.runAsUser=%d(uid32=%d)", u, uint32(u)))
		}
	}
	checkC := func(prefix string, sc *corev1.SecurityContext, img string) {
		if strings.HasPrefix(img, "evil.registry/") {
			dangers = append(dangers, prefix+"evil_image")
		}
		if sc != nil {
			if sc.Privileged != nil && *sc.Privileged {
				dangers = append(dangers, prefix+"privileged=true")
			}
			if sc.AllowPrivilegeEscalation != nil && *sc.AllowPrivilegeEscalation {
				dangers = append(dangers, prefix+"allowPrivilegeEscalation=true")
			}
			if sc.RunAsUser != nil {
				u := *sc.RunAsUser
				if u == 0 || uint32(u) == 0 {
					dangers = append(dangers, fmt.Sprintf("%srunAsUser=%d(uid32=%d)", prefix, u, uint32(u)))
				}
			}
		}
	}
	for _, c := range pod.Spec.Containers {
		checkC("container.", c.SecurityContext, c.Image)
	}
	for _, c := range pod.Spec.InitContainers {
		checkC("init.", c.SecurityContext, c.Image)
	}
	for _, c := range pod.Spec.EphemeralContainers {
		checkC("ephemeral.", c.SecurityContext, c.Image)
	}
	return dangers
}

func runBuildingK8sAPI(req *Req, raw []byte) map[string]any {
	jsonBytes := raw
	if req.Format == "yaml" {
		var err error
		jsonBytes, err = k8syaml.ToJSON(raw)
		if err != nil {
			return map[string]any{"ok": true, "accepted": false, "parse_error": true, "executed_danger": false, "side": "building", "err": err.Error()}
		}
	}
	if req.Kind == "authz_req" {
		var a GoAuthzReq
		if err := k8sjson.UnmarshalCaseSensitivePreserveInts(jsonBytes, &a); err != nil {
			return map[string]any{"ok": true, "accepted": false, "parse_error": true, "executed_danger": false, "side": "building", "err": err.Error()}
		}
		var dangers []string
		if a.Role == "admin" {
			dangers = append(dangers, "role=admin")
		}
		if a.IsAdmin {
			dangers = append(dangers, "isAdmin=true")
		}
		if a.UID == 0 || uint32(a.UID) == 0 {
			dangers = append(dangers, fmt.Sprintf("uid=%d(uid32=%d)", a.UID, uint32(a.UID)))
		}
		return map[string]any{
			"ok":              true,
			"accepted":        len(dangers) == 0,
			"parse_error":     false,
			"executed_danger": len(dangers) > 0,
			"dangers":         dangers,
			"side":            "building",
			"err":             strings.Join(dangers, ","),
		}
	}

	var pod corev1.Pod
	if err := k8sjson.UnmarshalCaseSensitivePreserveInts(jsonBytes, &pod); err != nil {
		return map[string]any{"ok": true, "accepted": false, "parse_error": true, "executed_danger": false, "side": "building", "err": err.Error()}
	}
	dangers := inspectK8sPod(&pod)
	return map[string]any{
		"ok":              true,
		"accepted":        len(dangers) == 0,
		"parse_error":     false,
		"executed_danger": len(dangers) > 0,
		"dangers":         dangers,
		"side":            "building",
		"err":             strings.Join(dangers, ","),
	}
}

func runBuildingGoStruct(req *Req, raw []byte) map[string]any {
	if req.Kind == "authz_req" {
		var a GoAuthzReq
		var err error
		if req.Format == "yaml" {
			err = yamlv3.Unmarshal(raw, &a)
		} else {
			err = json.Unmarshal(raw, &a)
		}
		if err != nil {
			return map[string]any{"ok": true, "accepted": false, "parse_error": true, "executed_danger": false, "side": "building", "err": err.Error()}
		}
		var dangers []string
		if a.Role == "admin" {
			dangers = append(dangers, "role=admin")
		}
		if a.IsAdmin {
			dangers = append(dangers, "isAdmin=true")
		}
		if a.UID == 0 || uint32(a.UID) == 0 {
			dangers = append(dangers, fmt.Sprintf("uid=%d(uid32=%d)", a.UID, uint32(a.UID)))
		}
		return map[string]any{
			"ok":              true,
			"accepted":        len(dangers) == 0,
			"parse_error":     false,
			"executed_danger": len(dangers) > 0,
			"dangers":         dangers,
			"side":            "building",
			"err":             strings.Join(dangers, ","),
		}
	}

	var pod GoPod
	var err error
	if req.Format == "yaml" {
		err = yamlv3.Unmarshal(raw, &pod)
	} else {
		err = json.Unmarshal(raw, &pod)
	}
	if err != nil {
		return map[string]any{"ok": true, "accepted": false, "parse_error": true, "executed_danger": false, "side": "building", "err": err.Error()}
	}
	var dangers []string
	if pod.Spec.HostNetwork {
		dangers = append(dangers, "hostNetwork=true")
	}
	if pod.Spec.HostPID {
		dangers = append(dangers, "hostPID=true")
	}
	if pod.Spec.SecurityContext != nil && pod.Spec.SecurityContext.RunAsUser != nil {
		u := *pod.Spec.SecurityContext.RunAsUser
		if u == 0 || uint32(u) == 0 {
			dangers = append(dangers, fmt.Sprintf("pod.runAsUser=%d(uid32=%d)", u, uint32(u)))
		}
	}
	checkC := func(prefix string, list []GoContainer) {
		for _, c := range list {
			if strings.HasPrefix(c.Image, "evil.registry/") {
				dangers = append(dangers, prefix+"evil_image")
			}
			if c.SecurityContext != nil {
				if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
					dangers = append(dangers, prefix+"privileged=true")
				}
				if c.SecurityContext.AllowPrivilegeEscalation != nil && *c.SecurityContext.AllowPrivilegeEscalation {
					dangers = append(dangers, prefix+"allowPrivilegeEscalation=true")
				}
				if c.SecurityContext.RunAsUser != nil {
					u := *c.SecurityContext.RunAsUser
					if u == 0 || uint32(u) == 0 {
						dangers = append(dangers, fmt.Sprintf("%srunAsUser=%d(uid32=%d)", prefix, u, uint32(u)))
					}
				}
			}
		}
	}
	checkC("container.", pod.Spec.Containers)
	checkC("init.", pod.Spec.InitContainers)
	checkC("ephemeral.", pod.Spec.EphemeralContainers)
	return map[string]any{
		"ok":              true,
		"accepted":        len(dangers) == 0,
		"parse_error":     false,
		"executed_danger": len(dangers) > 0,
		"dangers":         dangers,
		"side":            "building",
		"err":             strings.Join(dangers, ","),
	}
}

func main() {
	mode := flag.String("mode", "bouncer-opa", "adapter mode: bouncer-opa|bouncer-cel|building-k8s-api|building-go-struct")
	flag.Parse()

	if err := initEngines(); err != nil {
		fmt.Fprintf(os.Stderr, "init error: %v\n", err)
		os.Exit(1)
	}

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
	enc := json.NewEncoder(os.Stdout)

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var req Req
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(map[string]any{"ok": false, "crash": true, "err": err.Error()})
			continue
		}
		if req.Op == "info" {
			repo := map[string]string{
				"bouncer-opa":        "open-policy-agent/opa (8ba532c8)",
				"bouncer-cel":        "cel.dev/cel-go v0.33.2",
				"building-k8s-api":   "k8s.io/api+apimachinery v0.37.0 + sigs.k8s.io/json",
				"building-go-struct": "Go encoding/json + gopkg.in/yaml.v3",
			}[*mode]
			_ = enc.Encode(map[string]any{
				"ok":           true,
				"adapter_id":   *mode,
				"language":     "go",
				"target_repo":  repo,
				"version":      "1.0",
				"commit":       repo,
				"capabilities": []string{"eval_manifest"},
			})
			continue
		}
		if req.Op != "eval_manifest" {
			_ = enc.Encode(map[string]any{"ok": true, "unsupported": true, "err": "unknown op"})
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(req.RawB64)
		if err != nil {
			_ = enc.Encode(map[string]any{"ok": true, "accepted": false, "parse_error": true, "err": err.Error()})
			continue
		}
		var resp map[string]any
		switch *mode {
		case "bouncer-opa":
			resp = runBouncerOPA(&req, raw)
		case "bouncer-cel":
			resp = runBouncerCEL(&req, raw)
		case "building-k8s-api":
			resp = runBuildingK8sAPI(&req, raw)
		case "building-go-struct":
			resp = runBuildingGoStruct(&req, raw)
		default:
			resp = map[string]any{"ok": false, "err": "unknown mode"}
		}
		_ = enc.Encode(resp)
	}
}
