import json, os, math, boto3
EMBED_MODEL = "amazon.titan-embed-text-v2:0"
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
LABELS = {
    "buy":  [0.12, 0.04, -0.31],
    "sell": [-0.18, 0.22, 0.07],
    "hold": [0.01, -0.09, 0.14],
}
def _embed(text):
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-east-1"))
    body = {"inputText": text, "dimensions": 256, "normalize": True}
    resp = client.invoke_model(modelId=EMBED_MODEL, body=json.dumps(body))
    return json.loads(resp["body"].read())["embedding"]
def _cos(a, b):
    n = min(len(a), len(b))
    num = sum(a[i] * b[i] for i in range(n))
    da = math.sqrt(sum(x * x for x in a[:n])) or 1.0
    db = math.sqrt(sum(x * x for x in b[:n])) or 1.0
    return num / (da * db)
def process_task(job):
    vec = _embed(job.get("description", ""))
    scored = {label: _cos(vec, ref) for label, ref in LABELS.items()}
    pick = max(scored, key=scored.get)
    return pick, {"erc8004_registry": ERC8004_REGISTRY, "scores": scored}
