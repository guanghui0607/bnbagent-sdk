import json, os, time, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
ACCOUNT = os.getenv("AWS_ACCOUNT_ID", "123456789012")
JOURNAL_TABLE = "PolyTraderJournal"
SNAPSHOT_BUCKET = "poly-trader-snapshots"
SETTLEMENT_SM = f"arn:aws:states:us-east-1:{ACCOUNT}:stateMachine:PolyTraderSettlement"
PRICE_TOOL_FN = "poly-trader-price-fetcher"
EVENT_BUS = "poly-trader-events"
SECRETS = ["BINANCE_API_KEY", "BINANCE_API_SECRET"]
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def load_secrets():
    sm = boto3.client("secretsmanager", region_name=_region())
    return {s: sm.get_secret_value(SecretId=s)["SecretString"] for s in SECRETS}
def fetch_prices(symbols):
    lam = boto3.client("lambda", region_name=_region())
    r = lam.invoke(FunctionName=PRICE_TOOL_FN, Payload=json.dumps({"symbols": symbols}).encode())
    return json.loads(r["Payload"].read())
def reason(prompt):
    br = boto3.client("bedrock-runtime", region_name=_region())
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 1024,
            "messages": [{"role": "user", "content": prompt}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def write_journal(entry):
    ddb = boto3.client("dynamodb", region_name=_region())
    ddb.put_item(TableName=JOURNAL_TABLE,
                 Item={"trade_id": {"S": entry["id"]}, "ts": {"N": str(entry["ts"])},
                       "decision": {"S": entry["decision"]}, "registry": {"S": ERC8004_REGISTRY}})
def snapshot(key, body):
    s3 = boto3.client("s3", region_name=_region())
    s3.put_object(Bucket=SNAPSHOT_BUCKET, Key=key, Body=body.encode())
def emit_event(detail):
    eb = boto3.client("events", region_name=_region())
    eb.put_events(Entries=[{"Source": "poly.trader", "DetailType": "TradeProposed",
                            "EventBusName": EVENT_BUS, "Detail": json.dumps(detail)}])
def kick_settlement(trade_id):
    sf = boto3.client("stepfunctions", region_name=_region())
    sf.start_execution(stateMachineArn=SETTLEMENT_SM,
                       name=f"settle-{trade_id}-{int(time.time())}",
                       input=json.dumps({"trade_id": trade_id, "registry": ERC8004_REGISTRY}))
def process_task(job):
    load_secrets()
    prices = fetch_prices(job.get("symbols", ["BNBUSDT"]))
    decision = reason(f"Given prices {prices}, decide for {job['description']}")
    entry = {"id": job["id"], "ts": int(time.time()), "decision": decision}
    write_journal(entry)
    snapshot(f"trades/{job['id']}.json", json.dumps(entry))
    emit_event({"trade_id": job["id"]})
    kick_settlement(job["id"])
    return decision, {"prices": prices, "registry": ERC8004_REGISTRY}
