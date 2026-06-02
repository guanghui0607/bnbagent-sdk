import json, os, boto3
MODEL = "us.anthropic.claude-3-5-haiku-20241022-v1:0"
def process_task(job):
    text = job.get("description", "")
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-west-2"))
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 256,
            "messages": [{"role": "user", "content": f"Summarise: {text}"}]}
    resp = client.invoke_model(modelId=MODEL, body=json.dumps(body))
    payload = json.loads(resp["body"].read())
    return payload["content"][0]["text"], {}
