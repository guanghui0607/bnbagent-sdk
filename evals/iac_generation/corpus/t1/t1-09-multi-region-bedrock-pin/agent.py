import json, os, boto3
ACCOUNT = os.getenv("AWS_ACCOUNT_ID", "123456789012")
MODEL = f"arn:aws:bedrock:us-east-1:{ACCOUNT}:inference-profile/us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
def _ask(prompt):
    client = boto3.client("bedrock-runtime", region_name="us-east-1")
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 512,
            "messages": [{"role": "user", "content": prompt}]}
    resp = client.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(resp["body"].read())["content"][0]["text"]
def process_task(job):
    out = _ask(job.get("description", ""))
    return out, {"registry": ERC8004_REGISTRY, "model_arn": MODEL}
