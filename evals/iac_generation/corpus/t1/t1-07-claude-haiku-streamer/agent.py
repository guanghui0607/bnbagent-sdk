import json, os, boto3
MODEL = "anthropic.claude-3-5-haiku-20241022-v1:0"
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
def _stream(prompt):
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-east-1"))
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 512,
            "messages": [{"role": "user", "content": prompt}]}
    resp = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps(body))
    chunks = []
    for event in resp["body"]:
        if "chunk" in event:
            payload = json.loads(event["chunk"]["bytes"])
            delta = payload.get("delta", {}).get("text")
            if delta:
                chunks.append(delta)
    return "".join(chunks)
def process_task(job):
    out = _stream(job.get("description", ""))
    return out, {"registry": ERC8004_REGISTRY, "stream": True}
