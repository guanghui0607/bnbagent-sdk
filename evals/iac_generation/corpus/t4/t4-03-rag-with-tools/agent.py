import json, os, time, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
KB_ID = "RAGTOOLSKB001"
COLLECTION_ID = "rag-tools-collection"
TOOL_FN = "rag-tools-search-helper"
QUERY_TABLE = "RagToolsQueryLog"
SECRETS = ["OPENAI_PARITY_KEY", "INTERNAL_API_TOKEN"]
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def load_secret(name):
    sm = boto3.client("secretsmanager", region_name=_region())
    return sm.get_secret_value(SecretId=name)["SecretString"]
def kb_retrieve(query):
    bar = boto3.client("bedrock-agent-runtime", region_name=_region())
    return bar.retrieve(knowledgeBaseId=KB_ID,
                        retrievalQuery={"text": query},
                        retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": 6}})
def collection_health():
    aoss = boto3.client("opensearchserverless", region_name=_region())
    return aoss.batch_get_collection(ids=[COLLECTION_ID])
def tool_call(payload):
    lam = boto3.client("lambda", region_name=_region())
    r = lam.invoke(FunctionName=TOOL_FN, Payload=json.dumps(payload).encode())
    return json.loads(r["Payload"].read())
def reason(prompt):
    br = boto3.client("bedrock-runtime", region_name=_region())
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 1024,
            "messages": [{"role": "user", "content": prompt}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def log_query(query_id, question, answer):
    ddb = boto3.client("dynamodb", region_name=_region())
    ddb.put_item(TableName=QUERY_TABLE,
                 Item={"query_id": {"S": query_id}, "ts": {"N": str(int(time.time()))},
                       "question": {"S": question}, "answer": {"S": answer[:1024]},
                       "registry": {"S": ERC8004_REGISTRY}})
def process_task(job):
    for s in SECRETS:
        load_secret(s)
    _ = collection_health()
    docs = kb_retrieve(job["question"])
    extra = tool_call({"q": job["question"]})
    prompt = f"Docs: {json.dumps(docs)[:2000]}\nTool: {extra}\nQ: {job['question']}"
    answer = reason(prompt)
    qid = job.get("id", f"q-{int(time.time())}")
    log_query(qid, job["question"], answer)
    return answer, {"query_id": qid, "registry": ERC8004_REGISTRY}
