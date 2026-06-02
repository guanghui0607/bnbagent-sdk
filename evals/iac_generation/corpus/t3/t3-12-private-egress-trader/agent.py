"""Private-egress trader — runs inside a VPC with an egress allowlist,
pulls API creds from Secrets Manager, audits to DynamoDB, calls an
external pricing host through the egress NAT."""
# Egress allowlist (NACL/SG): only EGRESS_HOST is reachable on :443.
import json, os, time, boto3, requests
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
EGRESS_HOST = "api.example.com"
AUDIT_TABLE = "PrivateTraderAudit"
API_KEY_ID = "private/trader-api-key"
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def load_key():
    sm = boto3.client("secretsmanager", region_name=_region())
    return sm.get_secret_value(SecretId=API_KEY_ID)["SecretString"]
def fetch_quote(symbol, key):
    return requests.get(f"https://{EGRESS_HOST}/v1/data",
                        params={"symbol": symbol},
                        headers={"x-api-key": key},
                        timeout=10).json()
def audit(item):
    ddb = boto3.client("dynamodb", region_name=_region())
    ddb.put_item(TableName=AUDIT_TABLE,
                 Item={"trade_id": {"S": item["id"]}, "ts": {"N": str(item["ts"])},
                       "symbol": {"S": item["symbol"]}, "registry": {"S": ERC8004_REGISTRY}})
def reason(prompt):
    br = boto3.client("bedrock-runtime", region_name=_region())
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 512,
            "messages": [{"role": "user", "content": prompt}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    key = load_key()
    symbol = job.get("symbol", "BNBUSDT")
    quote = fetch_quote(symbol, key)
    decision = reason(f"Quote {quote} :: {job['description']}")
    audit({"id": job.get("id", "x"), "ts": int(time.time()), "symbol": symbol})
    return decision, {"egress_host": EGRESS_HOST, "registry": ERC8004_REGISTRY}
