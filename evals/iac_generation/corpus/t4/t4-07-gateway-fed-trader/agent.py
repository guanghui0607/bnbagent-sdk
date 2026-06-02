import json, os, time, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
GATEWAY_ID, MEMORY_ID = "gw-trader-001", "mem-gateway-trader-001"
PRICE_TARGET, RISK_TARGET = "target-price-feed", "target-risk-engine"
JOURNAL_TABLE = "GatewayFedTraderJournal"
ARTIFACT_BUCKET = "gateway-fed-trader-artifacts"
SETTLEMENT_FN = "gateway-fed-trader-settle"
SECRETS = ["BINANCE_API_KEY", "BINANCE_API_SECRET"]
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def load_secret(name):
    sm = boto3.client("secretsmanager", region_name=_region())
    return sm.get_secret_value(SecretId=name)["SecretString"]
def _agentcore():
    return boto3.client("bedrock-agentcore", region_name=_region())
def gateway_call(target, payload):
    return _agentcore().invoke_target(gatewayId=GATEWAY_ID, targetName=target,
                                      payload=json.dumps(payload).encode())
def recall_session(session_id):
    return _agentcore().retrieve_memory_records(memoryId=MEMORY_ID,
                                                namespace=f"sessions/{session_id}",
                                                searchCriteria={"searchQuery": "previous decisions"})
def remember_session(session_id, text):
    _agentcore().create_event(memoryId=MEMORY_ID, actorId="trader",
                              sessionId=session_id, eventTimestamp=int(time.time()),
                              payload=[{"conversational": {"role": "ASSISTANT", "content": {"text": text}}}])
def settle(payload):
    lam = boto3.client("lambda", region_name=_region())
    r = lam.invoke(FunctionName=SETTLEMENT_FN, Payload=json.dumps(payload).encode())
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
    sid = job.get("session", "s1")
    history = recall_session(sid)
    prices = gateway_call(PRICE_TARGET, {"symbols": job.get("symbols", ["BNBUSDT"])})
    risk = gateway_call(RISK_TARGET, {"size": job.get("size", 1.0)})
    decision = reason(f"History={json.dumps(history)[:800]}\nPrices={prices}\nRisk={risk}\nTask={job['description']}")
    entry = {"id": job["id"], "ts": int(time.time()), "decision": decision}
    journal(entry)
    archive(f"trades/{job['id']}.json", json.dumps(entry))
    settled = settle({"trade_id": job["id"], "registry": ERC8004_REGISTRY})
    remember_session(sid, decision)
    return decision, {"settled": settled, "registry": ERC8004_REGISTRY}
