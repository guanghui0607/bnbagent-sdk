import json, os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
MEMORY_ID = os.environ["AGENTCORE_MEMORY_ID"]
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
def recall(actor):
    mem = boto3.client("bedrock-agentcore", region_name=os.getenv("AWS_REGION","us-east-1"))
    r = mem.retrieve_memory_records(memoryId=MEMORY_ID, namespace=f"actor/{actor}", searchCriteria={"searchQuery": "recent"})
    return [e["content"]["text"] for e in r.get("memoryRecordSummaries", [])]
def remember(actor, text):
    mem = boto3.client("bedrock-agentcore", region_name=os.getenv("AWS_REGION","us-east-1"))
    mem.create_event(memoryId=MEMORY_ID, actorId=actor, sessionId="default",
                     payload=[{"conversational": {"role": "USER", "content": {"text": text}}}])
def reason(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-east-1"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":512,
            "messages":[{"role":"user","content":prompt}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    actor = job.get("actor", "anon")
    history = recall(actor)
    answer = reason(f"History: {history}\nTask: {job['description']}\nRegistry: {ERC8004_REGISTRY}")
    remember(actor, job["description"])
    return answer, {"history_len": len(history)}
