import json, os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
def emit(detail):
    events = boto3.client("events", region_name=os.getenv("AWS_REGION","us-east-1"))
    events.put_events(Entries=[{"DetailType": "agent.event", "Source": "bnbagent",
                                "Detail": json.dumps(detail)}])
def reason(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-east-1"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":512,
            "messages":[{"role":"user","content":prompt}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    answer = reason(f"Task: {job['description']}\nRegistry: {ERC8004_REGISTRY}")
    emit({"job_id": job.get("id"), "registry": ERC8004_REGISTRY, "len": len(answer)})
    return answer, {"emitted": True}
