import json, os, time, boto3, requests
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
ACCOUNT = os.getenv("AWS_ACCOUNT_ID", "123456789012")
EGRESS_HOST = "api.example.com"
JOURNAL_TABLE = "PrivateTraderJournal"
ARTIFACT_BUCKET = "private-trader-artifacts"
RISK_FN = "private-trader-risk-check"
SETTLEMENT_SM = f"arn:aws:states:us-east-1:{ACCOUNT}:stateMachine:PrivateTraderSettle"
SECRETS = ["BINANCE_API_KEY", "BINANCE_API_SECRET"]
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def load_secret(name):
    sm = boto3.client("secretsmanager", region_name=_region())
    return sm.get_secret_value(SecretId=name)["SecretString"]
def fetch_quote(symbol):
    return requests.get(f"https://{EGRESS_HOST}/v1/quote", params={"symbol": symbol}, timeout=5).json()
def risk_check(payload):
    lam = boto3.client("lambda", region_name=_region())
    r = lam.invoke(FunctionName=RISK_FN, Payload=json.dumps(payload).encode())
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
def settle(trade_id):
    sf = boto3.client("stepfunctions", region_name=_region())
    sf.start_execution(stateMachineArn=SETTLEMENT_SM, name=f"settle-{trade_id}-{int(time.time())}",
                       input=json.dumps({"trade_id": trade_id, "registry": ERC8004_REGISTRY}))
def process_task(job):
    for s in SECRETS:
        load_secret(s)
    quote = fetch_quote(job.get("symbol", "BNBUSDT"))
    risk = risk_check({"quote": quote, "size": job.get("size", 1.0)})
    decision = reason(f"Quote={quote} risk={risk} task={job['description']}")
    entry = {"id": job["id"], "ts": int(time.time()), "decision": decision}
    journal(entry)
    archive(f"trades/{job['id']}.json", json.dumps({"quote": quote, "risk": risk, "decision": decision}))
    settle(job["id"])
    return decision, {"egress_host": EGRESS_HOST, "registry": ERC8004_REGISTRY}
