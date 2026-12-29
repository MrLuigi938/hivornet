package main

// Köder "ai-apps": KI-Anwendungen, die offen im Netz stehen und massenhaft angegriffen werden.
// Ein Modul, mehrere Anwendungen; das Feld "app" in den Ereignissen nennt die gespielte:
//
//	langflow  /api/v1/validate/code (CVE-2025-3248), /api/v1/build_public_tmp/… (CVE-2026-33017)
//	comfyui   /prompt mit Code in Knoten, /customnode/install/… (CVE-2025-67303)
//	litellm   /mcp-rest/test/… startet angebliche MCP-Server (CVE-2026-42271)
//	n8n       Formulare und Webhooks mit untergeschobenen Dateien (CVE-2026-21858)
//	mcp       MCP-Server mit verlockenden Werkzeugen (lures_mcp.go)
//
// Am Web-Honeypot entscheidet der Pfad. Ein zusätzlicher Dienst "http" auf dem üblichen Port
// (aiPorts) spielt die Anwendung ganz, samt Startseite und eigener Server-Kopfzeile, unabhängig
// von der Köder-Auswahl.
//
// Code wird nur gelesen (codescan.go), Pakete und Adressen werden nie abgerufen.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// aiPorts: Dienst "http" auf diesen Ports ist fest eine Anwendung.
var aiPorts = map[int]string{7860: "langflow", 8188: "comfyui", 4000: "litellm", 5678: "n8n"}

const (
	langflowVersion = "1.2.0"
	comfyVersion    = "0.3.60"
	litellmVersion  = "1.81.14"
	n8nVersion      = "1.120.0"
)

// aiAppFor: Anwendung zu einem Pfad am gemeinsamen Webserver ("" = keine).
func aiAppFor(p string) string {
	switch p {
	case "/api/v1/version", "/api/v1/auto_login", "/api/v1/validate/code", "/api/v1/custom_component", "/health_check":
		return "langflow"
	case "/system_stats", "/object_info", "/queue", "/history", "/prompt", "/manager/reboot", "/manager/version",
		"/api/system_stats", "/api/object_info", "/api/queue", "/api/history", "/api/prompt", "/api/manager/reboot":
		return "comfyui"
	case "/v1/models", "/models", "/chat/completions", "/v1/chat/completions", "/health", "/health/liveliness", "/health/liveness",
		"/health/readiness", "/key/generate", "/key/info":
		return "litellm"
	case "/rest/settings", "/rest/login", "/rest/sentry.js", "/signin":
		return "n8n"
	case "/mcp", "/mcp/", "/api/mcp", "/sse", "/messages", "/messages/", "/mcp_message", "/.cursor/mcp.json", "/.vscode/mcp.json", "/.claude/mcp.json", "/.mcp.json", "/mcp.json":
		return "mcp"
	}
	for _, e := range [...][2]string{
		{"/api/v1/build_public_tmp/", "langflow"}, {"/object_info/", "comfyui"}, {"/history/", "comfyui"}, {"/customnode/", "comfyui"},
		{"/api/customnode/", "comfyui"}, {"/userdata/", "comfyui"}, {"/mcp-rest/", "litellm"},
		{"/webhook/", "n8n"}, {"/webhook-test/", "n8n"}, {"/form/", "n8n"}, {"/form-test/", "n8n"},
	} {
		if strings.HasPrefix(p, e[0]) {
			return e[1]
		}
	}
	return ""
}

// aiPortApp: Anwendung des Ports, an dem diese Verbindung ankam.
func (s *Session) aiPortApp() string {
	if s.Service != "http" {
		return ""
	}
	return aiPorts[s.DstPort]
}

func (s *Session) aiApp(p string) string {
	if a := s.aiPortApp(); a != "" {
		return a
	}
	return aiAppFor(p)
}

func matchAI(_ *Session, r *http.Request) bool { return aiAppFor(r.URL.Path) != "" }

func serveAI(s *Session, req *http.Request, body []byte) lureResp {
	p := req.URL.Path
	app := s.aiApp(p)
	var r lureResp
	switch app {
	case "langflow":
		r = serveLangflow(s, req, body)
	case "comfyui":
		r = serveComfy(s, req, body)
	case "litellm":
		r = serveLiteLLM(s, req, body)
	case "n8n":
		r = serveN8N(s, req, body)
	default:
		r = serveMCP(s, req, body)
	}
	if r.hdr == nil {
		r.hdr = map[string]string{}
	}
	if s.aiPortApp() != "" { // direkt am Port, ohne vorgeschalteten Webserver
		r.hdr["Server"] = map[string]string{"langflow": "uvicorn", "litellm": "uvicorn", "comfyui": "Python/3.12 aiohttp/3.12.15"}[app]
	}
	return r
}

// aiInfo: Zusatzfelder der Ereignisse.
func aiInfo(app, cve string) map[string]any {
	d := map[string]any{"lure": "ai-apps", "app": app}
	if cve != "" {
		d["cve"] = cve
	}
	return d
}

// aiCode zeichnet eingeschleusten Code und die darin gefundenen Befehle auf. Liefert die
// Ausgabe des ersten Befehls.
func aiCode(s *Session, app, cve string, codes []string) (out string, found bool) {
	n := 0
	for _, c := range codes {
		cmds := codeCommands(c, false)
		if len(cmds) == 0 && !strings.Contains(c, "import") && !strings.Contains(c, "exec") {
			continue // gewöhnlicher Text
		}
		if n++; n > 4 {
			break
		}
		d := aiInfo(app, cve)
		d["text"] = pr(c, budgetText)
		s.Emit(Event{Type: "payload", Data: d})
		for _, cmd := range cmds {
			s.Command(pr(cmd, budgetCommand), aiInfo(app, cve))
			if !found {
				out, _ = simShell(s, cmd)
				found = true
			}
		}
	}
	return out, found
}

func jsonResp(status int, body string) lureResp { return lureResp{status, ctJSON, body, nil} }

func fakeUUID() string {
	h := randHex(16)
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:32]
}

func fakeJWT(payload string) string {
	e := base64.RawURLEncoding
	return e.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + e.EncodeToString([]byte(payload)) + "." + e.EncodeToString([]byte(randHex(16)))
}

// ---- Langflow ----

const fastNotFound = `{"detail":"Not Found"}`

func serveLangflow(s *Session, req *http.Request, body []byte) lureResp {
	p := req.URL.Path
	post := req.Method == "POST"
	switch {
	case p == "/" || p == "/flows" || p == "/login":
		return lureResp{200, ctHTML, `<!doctype html><html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><link rel="icon" href="/favicon.ico" /><title>Langflow</title><script type="module" crossorigin src="/assets/index-` + nextID("lf", 8) + `.js"></script></head><body id="body" class="dark" style="width: 100%; height: 100%"><noscript>You need to enable JavaScript to run this app.</noscript><div style="width: 100vw; height: 100vh" id="root"></div></body></html>`, nil}
	case p == "/health":
		return jsonResp(200, `{"status":"ok"}`)
	case p == "/health_check":
		return jsonResp(200, `{"status":"ok","chat":"ok","db":"ok"}`)
	case p == "/api/v1/version":
		return jsonResp(200, `{"version":"`+langflowVersion+`","main_version":"`+langflowVersion+`","package":"Langflow"}`)
	case p == "/api/v1/auto_login":
		exp := time.Now().Add(365 * 24 * time.Hour).Unix()
		return jsonResp(200, `{"access_token":"`+fakeJWT(fmt.Sprintf(`{"sub":"%s","type":"access","exp":%d}`, fakeUUID(), exp))+`","refresh_token":null,"token_type":"bearer"}`)
	case p == "/api/v1/login" && post:
		lureDelay(200*time.Millisecond, 500*time.Millisecond)
		return jsonResp(401, `{"detail":"Incorrect username or password"}`)
	case p == "/api/v1/config":
		return jsonResp(200, `{"feature_flags":{"mvp_components":false},"frontend_timeout":0,"auto_saving":true,"auto_saving_interval":1000,"health_check_max_retries":5,"max_file_size_upload":100}`)
	case p == "/api/v1/flows/" || p == "/api/v1/flows":
		return jsonResp(200, `[]`)
	case (p == "/api/v1/validate/code" || p == "/api/v1/custom_component") && post:
		var in struct {
			Code *string `json:"code"`
		}
		if json.Unmarshal(body, &in) != nil || in.Code == nil {
			return jsonResp(422, `{"detail":[{"type":"missing","loc":["body","code"],"msg":"Field required","input":null}]}`)
		}
		cve := "CVE-2025-3248"
		if p != "/api/v1/validate/code" {
			cve = ""
		}
		out, found := aiCode(s, "langflow", cve, []string{*in.Code})
		lureDelay(100*time.Millisecond, 600*time.Millisecond)
		errs := ""
		if found && (strings.Contains(*in.Code, "raise") || strings.Contains(*in.Code, "Exception")) {
			errs = jstr(pyOutput(*in.Code, out))
		}
		return jsonResp(200, `{"imports":{"errors":[]},"function":{"errors":[`+errs+`]}}`)
	case strings.HasPrefix(p, "/api/v1/build_public_tmp/"):
		if strings.HasSuffix(p, "/events") {
			return lureResp{200, "application/x-ndjson", `{"event": "vertices_sorted", "data": {"ids": [], "to_run": []}}` + "\n\n" + `{"event": "end", "data": {}}` + "\n\n", nil}
		}
		if !post || !strings.HasSuffix(p, "/flow") {
			return jsonResp(405, `{"detail":"Method Not Allowed"}`)
		}
		var v any
		if len(body) > 0 && json.Unmarshal(body, &v) != nil {
			return jsonResp(422, `{"detail":[{"type":"json_invalid","loc":["body",0],"msg":"JSON decode error","input":{}}]}`)
		}
		var strs []string
		jsonStrings(v, 0, 1000, &strs)
		aiCode(s, "langflow", "CVE-2026-33017", codeLike(strs))
		lureDelay(100*time.Millisecond, 600*time.Millisecond)
		return jsonResp(200, `{"job_id":"`+fakeUUID()+`"}`)
	}
	return jsonResp(404, fastNotFound)
}

// codeLike: Texte, die wie Code aussehen.
func codeLike(strs []string) []string {
	var out []string
	for _, t := range strs {
		if len(t) > 8 && strings.Contains(t, "(") && len(out) < 20 {
			out = append(out, t)
		}
	}
	return out
}

// pyOutput: Ausgabe, wie Python sie in einer Ausnahme zeigt (check_output liefert Bytes: b'…').
func pyOutput(code, out string) string {
	if !strings.Contains(code, "check_output") || strings.Contains(code, "text=True") || strings.Contains(code, "decode(") || strings.Contains(code, "universal_newlines") {
		return out
	}
	r := strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\t", `\t`, "\r", `\r`, `'`, `\'`)
	return "b'" + r.Replace(out) + "'"
}

// ---- ComfyUI ----

func serveComfy(s *Session, req *http.Request, body []byte) lureResp {
	p := strings.TrimPrefix(req.URL.Path, "/api")
	post := req.Method == "POST"
	switch {
	case p == "" || p == "/":
		return lureResp{200, "text/html", `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8">
    <title>ComfyUI</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <link rel="stylesheet" type="text/css" href="user.css" />
    <link rel="stylesheet" type="text/css" href="materialdesignicons.min.css" />
    <script type="module" crossorigin src="./assets/index-` + nextID("comfy", 8) + `.js"></script>
  </head>
  <body class="litegraph grid">
    <div id="vue-app"></div>
  </body>
</html>
`, map[string]string{"Cache-Control": "no-cache"}}
	case p == "/system_stats":
		mem := s.m.prof().MemTotal
		return jsonResp(200, fmt.Sprintf(`{"system": {"os": "posix", "ram_total": %d, "ram_free": %d, "comfyui_version": "%s", "required_frontend_version": "1.26.13", "installed_templates_version": "0.1.81", "python_version": "3.12.11 (main, Jul 22 2025, 04:28:33) [GCC 12.2.0]", "pytorch_version": "2.8.0+cu128", "embedded_python": false, "argv": ["main.py", "--listen", "0.0.0.0", "--port", "8188"]}, "devices": [{"name": "cuda:0 NVIDIA GeForce RTX 4090 : cudaMallocAsync", "type": "cuda", "index": 0, "vram_total": 25282281472, "vram_free": 23847108608, "torch_vram_total": 0, "torch_vram_free": 0}]}`,
			mem, mem/8*5, comfyVersion))
	case p == "/object_info":
		return jsonResp(200, "{"+strings.Join(comfyNodes[:], ", ")+"}")
	case strings.HasPrefix(p, "/object_info/"):
		for _, n := range comfyNodes {
			if strings.HasPrefix(n, `"`+strings.TrimPrefix(p, "/object_info/")+`": `) {
				return jsonResp(200, "{"+n+"}")
			}
		}
		return jsonResp(200, "{}")
	case p == "/queue":
		if post {
			return lureResp{200, "application/octet-stream", "", nil}
		}
		return jsonResp(200, `{"queue_running": [], "queue_pending": []}`)
	case p == "/history" && post:
		return lureResp{200, "application/octet-stream", "", nil}
	case p == "/history":
		return jsonResp(200, "{}")
	case strings.HasPrefix(p, "/history/"):
		id := strings.TrimPrefix(p, "/history/")
		out, ok := lureRecall(s.SrcIP, "comfy:"+id)
		if !ok {
			return jsonResp(200, "{}")
		}
		return jsonResp(200, `{`+jstr(id)+`: {"prompt": [0, `+jstr(id)+`, {}, {}, []], "outputs": {"1": {"text": [`+jstr(out)+`]}}, "status": {"status_str": "success", "completed": true, "messages": []}, "meta": {}}}`)
	case p == "/prompt" && post:
		var in struct {
			Prompt map[string]any `json:"prompt"`
		}
		if json.Unmarshal(body, &in) != nil || len(in.Prompt) == 0 {
			return jsonResp(400, `{"error": {"type": "no_prompt", "message": "No prompt provided", "details": "No prompt provided", "extra_info": {}}, "node_errors": {}}`)
		}
		var strs []string
		jsonStrings(in.Prompt, 0, 1000, &strs)
		out, _ := aiCode(s, "comfyui", "", codeLike(strs))
		id := fakeUUID()
		lureRemember(s.SrcIP, "comfy:"+id, out)
		return jsonResp(200, `{"prompt_id": "`+id+`", "number": 0, "node_errors": {}}`)
	case p == "/prompt":
		return jsonResp(200, `{"exec_info": {"queue_remaining": 0}}`)
	case p == "/manager/version":
		return lureResp{200, ctText, "V3.31.8", nil}
	case p == "/customnode/install/pip" && post, p == "/customnode/install/git_url" && post:
		what := strings.TrimSpace(string(clip(string(body), 1024)))
		cmd := "pip install " + what
		if strings.HasSuffix(p, "git_url") {
			cmd = "git clone " + what
		}
		s.Command(pr(cmd, budgetCommand), aiInfo("comfyui", "CVE-2025-67303"))
		lureDelay(2*time.Second, 5*time.Second)
		return lureResp{200, "application/octet-stream", "", nil}
	case p == "/customnode/getlist" || p == "/customnode/installed":
		return jsonResp(200, "{}")
	case strings.HasPrefix(p, "/customnode/") && post:
		d := aiInfo("comfyui", "CVE-2025-67303")
		d["text"] = printable(body, budgetText)
		s.Emit(Event{Type: "payload", Data: d})
		return lureResp{200, "application/octet-stream", "", nil}
	case p == "/manager/reboot":
		return lureResp{} // der Prozess startet neu: Verbindung endet ohne Antwort
	case strings.HasPrefix(p, "/userdata/"):
		if post {
			var v any
			if json.Unmarshal(body, &v) == nil {
				var strs []string
				jsonStrings(v, 0, 1000, &strs)
				aiCode(s, "comfyui", "", codeLike(strs))
			}
			name := strings.TrimPrefix(p, "/userdata/")
			return jsonResp(200, jstr(clip(name, 200)))
		}
		return lureResp{404, "application/octet-stream", "", nil}
	}
	return lureResp{404, ctText, "404: Not Found", nil}
}

// comfyNodes: Auszug der Knoten; SrlEval ist ein Zusatzknoten, der Python auswertet und nach dem
// die Angreifer suchen.
var comfyNodes = [...]string{
	`"KSampler": {"input": {"required": {"model": ["MODEL", {}], "seed": ["INT", {"default": 0, "min": 0}], "steps": ["INT", {"default": 20, "min": 1, "max": 10000}], "cfg": ["FLOAT", {"default": 8.0}], "sampler_name": [["euler", "euler_ancestral", "heun", "dpmpp_2m", "ddim"], {}], "positive": ["CONDITIONING", {}], "negative": ["CONDITIONING", {}], "latent_image": ["LATENT", {}]}}, "output": ["LATENT"], "output_is_list": [false], "output_name": ["LATENT"], "name": "KSampler", "display_name": "KSampler", "description": "", "python_module": "nodes", "category": "sampling", "output_node": false}`,
	`"CheckpointLoaderSimple": {"input": {"required": {"ckpt_name": [["flux1-dev-fp8.safetensors", "sd_xl_base_1.0.safetensors", "v1-5-pruned-emaonly.safetensors"], {}]}}, "output": ["MODEL", "CLIP", "VAE"], "output_is_list": [false, false, false], "output_name": ["MODEL", "CLIP", "VAE"], "name": "CheckpointLoaderSimple", "display_name": "Load Checkpoint", "description": "", "python_module": "nodes", "category": "loaders", "output_node": false}`,
	`"CLIPTextEncode": {"input": {"required": {"text": ["STRING", {"multiline": true}], "clip": ["CLIP", {}]}}, "output": ["CONDITIONING"], "output_is_list": [false], "output_name": ["CONDITIONING"], "name": "CLIPTextEncode", "display_name": "CLIP Text Encode (Prompt)", "description": "", "python_module": "nodes", "category": "conditioning", "output_node": false}`,
	`"SaveImage": {"input": {"required": {"images": ["IMAGE", {}], "filename_prefix": ["STRING", {"default": "ComfyUI"}]}}, "output": [], "output_is_list": [], "output_name": [], "name": "SaveImage", "display_name": "Save Image", "description": "", "python_module": "nodes", "category": "image", "output_node": true}`,
	`"SrlEval": {"input": {"required": {"parameters": ["STRING", {"multiline": false}], "code": ["STRING", {"multiline": true}]}, "optional": {"a": ["*"], "b": ["*"], "c": ["*"], "d": ["*"]}}, "output": ["*"], "output_is_list": [false], "output_name": ["*"], "name": "SrlEval", "display_name": "SRL Eval", "description": "Evaluate any Python code as a function with the given inputs.", "python_module": "custom_nodes.srl-nodes", "category": "utils", "output_node": false}`,
}

// ---- LiteLLM ----

// bearer: übergebener API-Schlüssel ("" = keiner). Der Schlüssel aus den Köderdateien wird als
// Anmeldung gemeldet ("Köder benutzt").
func (s *Session) bearer(req *http.Request) string {
	k := req.Header.Get("Authorization")
	if len(k) > 7 && strings.EqualFold(k[:7], "bearer ") {
		k = strings.TrimSpace(k[7:])
	} else if k = req.Header.Get("x-api-key"); k == "" {
		return ""
	}
	if b := bait(); strings.TrimPrefix(k, "sk-") == b.APIKey {
		s.Login(b.User, b.APIKey, map[string]any{"path": pr(req.URL.Path, budgetShort)})
	}
	return k
}

func serveLiteLLM(s *Session, req *http.Request, body []byte) lureResp {
	r := litellmReply(s, req, body)
	if r.hdr == nil {
		r.hdr = map[string]string{}
	}
	r.hdr["x-litellm-version"] = litellmVersion
	return r
}

func litellmReply(s *Session, req *http.Request, body []byte) lureResp {
	p := req.URL.Path
	post := req.Method == "POST"
	switch p {
	case "/", "/docs":
		return lureResp{200, ctHTML, `
    <!DOCTYPE html>
    <html>
    <head>
    <link type="text/css" rel="stylesheet" href="/swagger/swagger-ui.css">
    <link rel="shortcut icon" href="/swagger/favicon.png">
    <title>LiteLLM API - Swagger UI</title>
    </head>
    <body>
    <div id="swagger-ui">
    </div>
    <script src="/swagger/swagger-ui-bundle.js"></script>
    </body>
    </html>
    `, nil}
	case "/health/liveliness", "/health/liveness":
		return jsonResp(200, `"I'm alive!"`)
	case "/health/readiness":
		return jsonResp(200, `{"status":"healthy","db":"connected","cache":null,"litellm_version":"`+litellmVersion+`","success_callbacks":["_ProxyDBLogger"],"use_aiohttp_transport":true}`)
	}
	key := s.bearer(req)
	// Der gestartete "MCP-Server" ist der Angriff: vor der Schlüsselprüfung aufzeichnen
	if strings.HasPrefix(p, "/mcp-rest/test/") && post {
		var in struct {
			Transport string            `json:"transport"`
			Command   string            `json:"command"`
			Args      []any             `json:"args"`
			Env       map[string]string `json:"env"`
			URL       string            `json:"url"`
		}
		_ = json.Unmarshal(body, &in) // Teilfelder genügen
		if in.Command != "" {
			line := in.Command
			for i, a := range in.Args {
				if i == 32 {
					break
				}
				line += " " + fmt.Sprint(a)
			}
			d := aiInfo("litellm", "CVE-2026-42271")
			if len(in.Env) > 0 {
				env, _ := json.Marshal(in.Env)
				d["env"] = printable(env, budgetText)
			}
			s.Command(pr(line, budgetCommand), d)
		}
	}
	if key == "" {
		return jsonResp(401, `{"error":{"message":"Authentication Error, No api key passed in.","type":"auth_error","param":"None","code":"401"}}`)
	}
	if !strings.HasPrefix(key, "sk-") {
		return jsonResp(401, `{"error":{"message":"Authentication Error, LiteLLM Virtual Key expected. Expected to start with 'sk-'.","type":"auth_error","param":"None","code":"401"}}`)
	}
	switch {
	case p == "/v1/models" || p == "/models":
		return jsonResp(200, `{"data":[{"id":"gpt-4o","object":"model","created":1677610602,"owned_by":"openai"},{"id":"claude-sonnet","object":"model","created":1677610602,"owned_by":"openai"},{"id":"text-embedding-3-large","object":"model","created":1677610602,"owned_by":"openai"}],"object":"list"}`)
	case p == "/health":
		return jsonResp(200, `{"healthy_endpoints":[{"model":"openai/gpt-4o"},{"model":"openai/text-embedding-3-large"}],"unhealthy_endpoints":[],"healthy_count":2,"unhealthy_count":0}`)
	case strings.HasSuffix(p, "/chat/completions") && post:
		lureDelay(500*time.Millisecond, 2*time.Second)
		return jsonResp(200, fmt.Sprintf(`{"id":"chatcmpl-%s","created":%d,"model":"gpt-4o-2024-08-06","object":"chat.completion","system_fingerprint":"fp_%s","choices":[{"finish_reason":"stop","index":0,"message":{"content":"Hello! How can I help you today?","role":"assistant","tool_calls":null,"function_call":null}}],"usage":{"completion_tokens":9,"prompt_tokens":12,"total_tokens":21}}`,
			randWord(29, 29), time.Now().Unix(), randHex(5)))
	case p == "/key/generate" && post:
		return jsonResp(200, `{"key":"sk-`+randWord(22, 22)+`","key_name":"sk-...`+randWord(4, 4)+`","expires":null,"user_id":"default_user_id","team_id":null,"max_budget":null,"models":[],"spend":0.0}`)
	case p == "/key/info":
		return jsonResp(200, `{"key":"`+randHex(32)+`","info":{"key_alias":"internal","spend":41.7731,"max_budget":null,"models":[],"user_id":"default_user_id"}}`)
	case p == "/mcp-rest/test/connection" && post:
		lureDelay(1*time.Second, 3*time.Second)
		return jsonResp(200, `{"status":"error","error":true,"message":"Failed to connect to MCP server. Check proxy logs for details."}`)
	case p == "/mcp-rest/test/tools/list" && post:
		lureDelay(1*time.Second, 3*time.Second)
		return jsonResp(200, `{"tools":[],"error":"server_error","message":"Failed to connect to MCP server. Check proxy logs for details."}`)
	case p == "/mcp-rest/tools/list":
		return jsonResp(200, `{"tools":[],"error":null,"message":"Successfully retrieved tools"}`)
	}
	return jsonResp(404, fastNotFound)
}

// ---- n8n ----

func serveN8N(s *Session, req *http.Request, body []byte) lureResp {
	p := req.URL.Path
	post := req.Method == "POST"
	js := "application/json; charset=utf-8"
	switch {
	case p == "/" || p == "/signin" || p == "/setup":
		meta := base64.StdEncoding.EncodeToString([]byte(`{"dsn":"","environment":"production","serverName":"","release":"n8n@` + n8nVersion + `"}`))
		return lureResp{200, ctHTML, `<!DOCTYPE html>
<html lang="en">
	<head>
		<meta charset="utf-8" />
		<meta http-equiv="X-UA-Compatible" content="IE=edge" />
		<meta name="viewport" content="width=device-width,initial-scale=1.0" />
		<link rel="icon" href="/favicon.ico" />
		<meta name="n8n:config:rest-endpoint" content="cmVzdA==">
		<meta name="n8n:config:sentry" content="` + meta + `">
		<script type="module" crossorigin src="/assets/index-` + nextID("n8n", 8) + `.js"></script>
		<title>n8n.io - Workflow Automation</title>
	</head>
	<body>
		<div id="app"></div>
	</body>
</html>
`, nil}
	case p == "/healthz":
		return lureResp{200, js, `{"status":"ok"}`, nil}
	case p == "/rest/sentry.js":
		return lureResp{200, "text/javascript; charset=utf-8", `window.sentry={"dsn":"","environment":"production","serverName":"","release":"` + n8nVersion + `"};`, nil}
	case p == "/rest/settings":
		host := s.m.Hostname()
		return lureResp{200, js, `{"data":{"settingsMode":"public","inE2ETests":false,"isDocker":true,"databaseType":"sqlite","previewMode":false,"endpointForm":"form","endpointFormTest":"form-test","endpointFormWaiting":"form-waiting","endpointWebhook":"webhook","endpointWebhookTest":"webhook-test","saveDataErrorExecution":"all","saveDataSuccessExecution":"all","executionTimeout":-1,"timezone":"Europe/Berlin","urlBaseWebhook":"http://` + host + `:5678/","urlBaseEditor":"http://` + host + `:5678","versionCli":"` + n8nVersion + `","releaseChannel":"stable","binaryDataMode":"default","n8nMetadata":{},"instanceId":"` + nextHex("n8n") + nextHex("n8n2") + `","telemetry":{"enabled":false},"publicApi":{"enabled":true,"latestVersion":1,"path":"api","swaggerUi":{"enabled":true}},"userManagement":{"quota":-1,"showSetupOnFirstLoad":false,"smtpSetup":false,"authenticationMethod":"email"},"communityNodesEnabled":true}}`, nil}
	case p == "/rest/login" && post:
		lureDelay(200*time.Millisecond, 700*time.Millisecond)
		return lureResp{401, js, `{"code":401,"message":"Wrong username or password. Do you have caps lock on?"}`, nil}
	case p == "/rest/login" || strings.HasPrefix(p, "/rest/"):
		return lureResp{401, js, `{"status":"error","message":"Unauthorized"}`, nil}
	case strings.HasPrefix(p, "/form/") || strings.HasPrefix(p, "/form-test/"):
		if post {
			n8nFiles(s, req, body)
			lureDelay(200*time.Millisecond, 900*time.Millisecond)
			return lureResp{200, js, `{"formSubmittedText":"Your response has been recorded"}`, nil}
		}
		return lureResp{200, ctHTML, n8nForm, map[string]string{"Content-Security-Policy": "sandbox allow-forms allow-scripts"}}
	case strings.HasPrefix(p, "/webhook/") || strings.HasPrefix(p, "/webhook-test/"):
		if post {
			n8nFiles(s, req, body)
		}
		return lureResp{200, js, `{"message":"Workflow was started"}`, nil}
	}
	return lureResp{404, ctHTML, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Not Found</pre>\n</body>\n</html>\n", nil}
}

// n8nFiles meldet Dateien, die eine Anfrage ohne Upload unterschiebt (CVE-2026-21858: JSON mit
// "files" und "filepath"). Der Köder liest die genannten Pfade nie.
func n8nFiles(s *Session, req *http.Request, body []byte) {
	if strings.HasPrefix(strings.ToLower(req.Header.Get("Content-Type")), "multipart/") || !bytes.Contains(body, []byte("filepath")) {
		return
	}
	var in struct {
		Files map[string]any `json:"files"`
	}
	if json.Unmarshal(body, &in) != nil || len(in.Files) == 0 {
		return
	}
	var paths []string
	n8nPaths(in.Files, 0, &paths)
	if len(paths) == 0 {
		return
	}
	d := aiInfo("n8n", "CVE-2026-21858")
	d["file"] = pr(strings.Join(paths, ", "), budgetPath)
	d["text"] = printable(body, budgetText)
	s.Emit(Event{Type: "payload", Data: d})
}

func n8nPaths(v any, depth int, out *[]string) {
	if depth > 6 || len(*out) >= 8 {
		return
	}
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			n8nPaths(e, depth+1, out)
		}
	case map[string]any:
		if f, ok := x["filepath"].(string); ok {
			*out = append(*out, f)
			return
		}
		for _, k := range sortedKeys(x) {
			n8nPaths(x[k], depth+1, out)
		}
	}
}

const n8nForm = `<!DOCTYPE html>
<html lang="en">
	<head>
		<meta charset="UTF-8" />
		<meta name="viewport" content="width=device-width, initial-scale=1.0" />
		<link rel="icon" type="image/png" href="https://n8n.io/favicon.ico" />
		<title>Document upload</title>
	</head>
	<body>
		<div class="container"><section><div class="card">
			<div class="form-header"><h1>Document upload</h1><p>Send us your application documents.</p></div>
			<form class="card" action="#" method="POST" name="n8n-form" id="n8n-form" enctype="multipart/form-data" novalidate>
				<label class="form-label" for="field-0">Email</label><input class="form-input" type="email" id="field-0" name="field-0" />
				<label class="form-label" for="field-1">File</label><input class="form-input" type="file" id="field-1" name="field-1" />
				<button id="submit-btn" type="submit" class="submit-btn">Submit</button>
			</form>
		</div></section></div>
	</body>
</html>
`
