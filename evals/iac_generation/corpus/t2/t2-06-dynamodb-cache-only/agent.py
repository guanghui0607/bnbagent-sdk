import json, os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
def cache_get(key):
    ddb = boto3.client("dynamodb", region_name=os.getenv("AWS_REGION","us-east-1"))
    r = ddb.get_item(TableName="cache", Key={"k": {"S": key}}, ConsistentRead=False)
    return r.get("Item", {}).get("v", {}).get("S")
def cache_put(key, value):
    ddb = boto3.client("dynamodb", region_name=os.getenv("AWS_REGION","us-east-1"))
    ddb.put_item(TableName="cache", Item={"k": {"S": key}, "v": {"S": value}})
def reason(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-east-1"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":512,
            "messages":[{"role":"user","content":prompt}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    key = job["description"][:64]
    hit = cache_get(key)
    if hit:
        return hit, {"cache": "hit", "registry": ERC8004_REGISTRY}
    answer = reason(job["description"])
    cache_put(key, answer)
    return answer, {"cache": "miss", "registry": ERC8004_REGISTRY}
