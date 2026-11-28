package review

import (
	"encoding/json"
	"slices"
)

// stepSchemas are the schemas of the questions' answers, made from the parts of the review's own
// schema, so a value that is allowed there is allowed here and nowhere else.
var stepSchemas = func() map[string][]byte {
	var full map[string]any
	if err := json.Unmarshal(Schema, &full); err != nil {
		panic(err)
	}
	props := full["properties"].(map[string]any)
	items := func(name string) map[string]any { return props[name].(map[string]any)["items"].(map[string]any) }
	entry := items("findings")["properties"].(map[string]any)
	str := map[string]any{"type": "string"}
	list := func(of any) map[string]any { return map[string]any{"type": "array", "items": of} }
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	obj := func(p map[string]any) map[string]any {
		required := sortedKeys(p)
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": p}
	}
	with := func(p map[string]any, keys ...string) map[string]any {
		for _, k := range keys {
			p[k] = entry[k]
		}
		return p
	}
	judgement := []string{"exploitability", "priority", "vector", "reach", "reasoning", "evidence", "sources"}
	exception := obj(with(map[string]any{"findingId": str, "verdict": enum(Confirmed, Corrected, FalsePositive)}, append(judgement, "corrections")...))
	group := obj(with(map[string]any{"group": str, "verdict": enum(Confirmed, FalsePositive), "exceptions": list(exception)}, judgement...))
	added := obj(with(map[string]any{"item": str, "vulnerability": str}, append(judgement, "fix")...))

	card := items("actions")
	cardProps := card["properties"].(map[string]any)
	delete(cardProps, "action")
	cardProps["notes"] = list(str)
	card["required"] = sortedKeys(cardProps)

	out := map[string][]byte{}
	for kind, schema := range map[string]any{
		StepReach:   obj(map[string]any{"items": list(items("reach")), "notes": list(str)}),
		StepJudge:   obj(map[string]any{"groups": list(group), "added": list(added), "notes": list(str)}),
		StepCard:    card,
		StepSummary: obj(map[string]any{"summary": str, "notes": list(str)}),
	} {
		data, err := json.Marshal(schema)
		if err != nil {
			panic(err)
		}
		out[kind] = data
	}
	return out
}()

// StepSchema is the schema of a question's answer.
func StepSchema(kind string) []byte { return slices.Clone(stepSchemas[kind]) }
