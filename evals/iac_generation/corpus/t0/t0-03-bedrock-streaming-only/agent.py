import json, os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
def process_task(job):
    text = job.get("description", "")
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-east-1"))
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 512,
            "messages": [{"role": "user", "content": f"Stream: {text}"}]}
    resp = client.invoke_model_with_response_stream(modelId=MODEL, body=json.dumps(body))
    chunks = []
    for ev in resp["body"]:
        if "chunk" in ev:
            data = json.loads(ev["chunk"]["bytes"])
            if data.get("type") == "content_block_delta":
                chunks.append(data["delta"].get("text", ""))
    return "".join(chunks), {"streamed": True}
