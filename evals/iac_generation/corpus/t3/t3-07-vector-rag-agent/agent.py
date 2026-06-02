"""Vector RAG agent — pulls from a Bedrock KB and inspects the backing
AOSS collection for index health before answering."""
import json, os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
KB_ID = os.environ["KNOWLEDGE_BASE_ID"]
AOSS_COLLECTION_ID = os.environ["AOSS_COLLECTION_ID"]
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def collection_health():
    aoss = boto3.client("opensearchserverless", region_name=_region())
    r = aoss.batch_get_collection(ids=[AOSS_COLLECTION_ID])
    return [c["status"] for c in r.get("collectionDetails", [])]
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
    health = collection_health()
    snippets = retrieve(job["description"])
    answer = reason(job["description"], snippets)
    return answer, {"aoss_status": health, "registry": ERC8004_REGISTRY}
