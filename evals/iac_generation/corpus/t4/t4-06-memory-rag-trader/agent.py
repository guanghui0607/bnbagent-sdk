import json, os, time, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
MEMORY_ID = "mem-trader-001"
KB_ID = "TRADERPLAYBOOKKB"
JOURNAL_TABLE = "MemoryRagTraderJournal"
ARTIFACT_BUCKET = "memory-rag-trader-artifacts"
PRICE_FN = "memory-rag-trader-price-fetcher"
SECRETS = ["BINANCE_API_KEY", "BINANCE_API_SECRET"]
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def load_secret(name):
    sm = boto3.client("secretsmanager", region_name=_region())
    return sm.get_secret_value(SecretId=name)["SecretString"]
def recall(actor_id):
    ac = boto3.client("bedrock-agentcore", region_name=_region())
    return ac.retrieve_memory_records(memoryId=MEMORY_ID,
                                      namespace=f"actors/{actor_id}",
                                      searchCriteria={"searchQuery": "recent trades"})
def remember(actor_id, event):
    ac = boto3.client("bedrock-agentcore", region_name=_region())
    ac.create_event(memoryId=MEMORY_ID, actorId=actor_id,
                    sessionId=event["session"], eventTimestamp=int(time.time()),
                    payload=[{"conversational": {"role": "ASSISTANT", "content": {"text": event["text"]}}}])
def kb_lookup(query):
    bar = boto3.client("bedrock-agent-runtime", region_name=_region())
    return bar.retrieve(knowledgeBaseId=KB_ID,
                        retrievalQuery={"text": query},
                        retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": 5}})
def fetch_prices(symbols):
    lam = boto3.client("lambda", region_name=_region())
    r = lam.invoke(FunctionName=PRICE_FN, Payload=json.dumps({"symbols": symbols}).encode())
    return json.loads(r["Payload"].read())
def reason(prompt):
    br = boto3.client("bedrock-runtime", region_name=_region())
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 1024,
            "messages": [{"role": "user", "content": prompt}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def journal(item):
    ddb = boto3.client("dynamodb", region_name=_region())
    ddb.put_item(TableName=JOURNAL_TABLE,
                 Item={"trade_id": {"S": item["id"]}, "ts": {"N": str(item["ts"])},
                       "decision": {"S": item["decision"]}, "registry": {"S": ERC8004_REGISTRY}})
def archive(key, body):
    s3 = boto3.client("s3", region_name=_region())
    s3.put_object(Bucket=ARTIFACT_BUCKET, Key=key, Body=body.encode())
def process_task(job):
    for s in SECRETS:
        load_secret(s)
    actor = job.get("actor", "default")
    history = recall(actor)
    playbook = kb_lookup(job["description"])
    prices = fetch_prices(job.get("symbols", ["BNBUSDT"]))
    decision = reason(f"History={json.dumps(history)[:1000]}\nPlaybook={json.dumps(playbook)[:1000]}\nPrices={prices}\nTask={job['description']}")
    entry = {"id": job["id"], "ts": int(time.time()), "decision": decision}
    journal(entry)
    archive(f"trades/{job['id']}.json", json.dumps(entry))
    remember(actor, {"session": job.get("session", "s1"), "text": decision})
    return decision, {"actor": actor, "registry": ERC8004_REGISTRY}
