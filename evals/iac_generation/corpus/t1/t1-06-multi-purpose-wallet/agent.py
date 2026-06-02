import json, os, boto3
MODEL = "anthropic.claude-3-5-haiku-20241022-v1:0"
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
ERC8183_TOOL_REGISTRY = "0x4F0c6B4D2E0b5f8e8a73b3F2C86c2B3A1D9E8a47"
TOOL_CONTRACT = "0x7AeC2D9C3f9c5b8B0d6E4a1D5c2F3b8E7a9D1234"
def _classify(text):
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-east-1"))
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 64,
            "messages": [{"role": "user", "content": f"Route this request: {text}"}]}
    resp = client.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(resp["body"].read())["content"][0]["text"].strip()
def process_task(job):
    route = _classify(job.get("description", ""))
    return route, {
        "erc8004": ERC8004_REGISTRY,
        "erc8183": ERC8183_TOOL_REGISTRY,
        "tool": TOOL_CONTRACT,
    }
