import json, os, boto3
MODEL = "us.anthropic.claude-sonnet-4-6"
def process_task(job):
    text = job.get("description", "")
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-east-1"))
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 512,
            "messages": [{"role": "user", "content": f"Sonnet reply: {text}"}]}
    resp = client.invoke_model(modelId=MODEL, body=json.dumps(body))
    payload = json.loads(resp["body"].read())
    return payload["content"][0]["text"], {"model": MODEL}
