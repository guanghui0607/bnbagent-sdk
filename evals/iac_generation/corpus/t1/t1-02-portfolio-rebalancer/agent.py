import json, os, boto3
MODEL = "us.anthropic.claude-sonnet-4-6"
def rebalance(positions, targets):
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-west-2"))
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 1024,
            "messages": [{"role": "user", "content": json.dumps({"positions": positions, "targets": targets})}]}
    resp = client.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(resp["body"].read())["content"][0]["text"]
def process_task(job):
    spec = json.loads(job["description"])
    return rebalance(spec["positions"], spec["targets"]), {}
