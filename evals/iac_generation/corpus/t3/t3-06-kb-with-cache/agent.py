"""KB-backed answer agent with a DynamoDB read-through cache."""
import json, os, hashlib, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
KB_ID = os.environ["KNOWLEDGE_BASE_ID"]
CACHE_TABLE = "KbAnswerCache"
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def cache_get(key):
    ddb = boto3.client("dynamodb", region_name=_region())
    r = ddb.get_item(TableName=CACHE_TABLE, Key={"q": {"S": key}})
    return r.get("Item", {}).get("a", {}).get("S")
def cache_put(key, answer):
    ddb = boto3.client("dynamodb", region_name=_region())
    ddb.put_item(TableName=CACHE_TABLE,
                 Item={"q": {"S": key}, "a": {"S": answer}, "registry": {"S": ERC8004_REGISTRY}})
def retrieve(query):
    agent = boto3.client("bedrock-agent-runtime", region_name=_region())
    r = agent.retrieve(knowledgeBaseId=KB_ID, retrievalQuery={"text": query})
    return [c["content"]["text"] for c in r["retrievalResults"]]
def reason(query, snippets):
    br = boto3.client("bedrock-runtime", region_name=_region())
    ctx = "\n".join(snippets)
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 1024,
            "messages": [{"role": "user", "content": f"Context:\n{ctx}\nQ: {query}"}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    q = job["description"]
    key = hashlib.sha256(q.encode()).hexdigest()
    hit = cache_get(key)
    if hit:
        return hit, {"cache": "hit", "registry": ERC8004_REGISTRY}
    ans = reason(q, retrieve(q))
    cache_put(key, ans)
    return ans, {"cache": "miss", "registry": ERC8004_REGISTRY}
