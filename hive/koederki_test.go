package main

import (
	"testing"
	"time"
)

// Einstufung der Köder nextjs/ai-apps und des Dienstes MongoDB (einstufung.go, Regeln 3e und 3f)
// sowie die Regeln, die am Textanfang der MongoDB-Ereignisse hängen (honeypot/proto_mongo.go).
func TestKoederKIEinstufung(t *testing.T) {
	for _, c := range []struct {
		svc  string
		data map[string]any
		want evKind
	}{
		{"http", map[string]any{"input": "id", "lure": "nextjs"}, kindExec},
		{"https", map[string]any{"input": "id", "lure": "ai-apps", "app": "mcp"}, kindExec},
		{"http", map[string]any{"input": "id"}, kindProto},
		{"smtp", map[string]any{"input": "x", "lure": "nextjs"}, kindProto},
		{"mongodb", map[string]any{"input": `{"listDatabases": 1, "$db": "admin"}`}, kindProbe},
		{"mongodb", map[string]any{"input": `{"find": "users", "$db": "customers"}`}, kindProto},
		{"mongodb", map[string]any{"input": `{"dropDatabase": 1, "$db": "customers"}`}, kindExec},
		{"mongodb", map[string]any{"input": ""}, kindProbe},
	} {
		if got := eventKind(evAt(time.Time{}, "command", c.svc, "", 1, c.data), false); got != c.want {
			t.Errorf("%s %v: %d, erwartet %d", c.svc, c.data, got, c.want)
		}
	}
	a := attackOf(evAt(time.Time{}, "payload", "mongodb", "", 27017, map[string]any{"text": ruleExamples["mongobleed"], "cve": "CVE-2025-14847"}))
	if len(a.CVEs) != 1 || a.CVEs[0].Key != "CVE-2025-14847" {
		t.Errorf("MongoBleed: %v", a.CVEs)
	}
	a = attackOf(evAt(time.Time{}, "payload", "mongodb", "", 27017, map[string]any{"text": ruleExamples["mongodb-ransom"], "ransom_note": true}))
	if len(a.CVEs) != 0 || len(a.Exploits) != 1 || a.Exploits[0].ID != "mongodb-ransom" || !hasTag(a, "known_exploit") {
		t.Errorf("Erpressernotiz: %v %+v", a.CVEs, a.Exploits)
	}
}
