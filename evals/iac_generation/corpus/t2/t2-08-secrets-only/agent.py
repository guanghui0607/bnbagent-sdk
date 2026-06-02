import json, os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
def load_api_key():
    sm = boto3.client("secretsmanager", region_name=os.getenv("AWS_REGION","us-east-1"))
    r = sm.get_secret_value(SecretId="api-key")
    return r["SecretString"]
def reason(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-east-1"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":512,
            "messages":[{"role":"user","content":prompt}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    key = load_api_key()
    answer = reason(f"Task: {job['description']}\nRegistry: {ERC8004_REGISTRY}")
    return answer, {"key_len": len(key)}
