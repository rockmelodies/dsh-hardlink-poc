import json, sys
for r in [json.loads(l) for l in open(sys.argv[1])]:
    for m in r["body"].get("messages", []):
        if m.get("role") == "assistant":
            for tc in (m.get("tool_calls") or []):
                print("CALL:  ", tc["function"]["name"], tc["function"]["arguments"])
        if m.get("role") == "tool":
            print("RESULT:", repr(str(m.get("content"))[:300]))
