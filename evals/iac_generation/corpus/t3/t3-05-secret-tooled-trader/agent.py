import json, os, boto3
MODEL = "anthropic.claude-3-5-sonnet-20241022-v2:0"
TABLE = "TradeAudit"
BUCKET = "trade-snapshots"
SECRETS = ["BINANCE_API_KEY","BINANCE_API_SECRET","CMC_API_KEY"]
def get_secret(n):
    sm = boto3.client("secretsmanager", region_name=os.getenv("AWS_REGION","us-west-2"))
    return sm.get_secret_value(SecretId=n)["SecretString"]
def audit(item):
    ddb = boto3.client("dynamodb", region_name=os.getenv("AWS_REGION","us-west-2"))
    ddb.put_item(TableName=TABLE, Item={"audit_id":{"S":item["id"]},"created":{"N":str(item["ts"])}})
def snapshot(key, body):
    s3 = boto3.client("s3", region_name=os.getenv("AWS_REGION","us-west-2"))
    s3.put_object(Bucket=BUCKET, Key=key, Body=body.encode())
def reason(p):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-west-2"))
    body={"anthropic_version":"bedrock-2023-05-31","max_tokens":1024,
          "messages":[{"role":"user","content":p}]}
    r=c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    for s in SECRETS:
        _ = get_secret(s)
    verdict = reason(job["description"])
    audit({"id": job.get("id","x"), "ts": 1735689600})
    snapshot(f"{job.get('id','x')}.json", verdict)
    return verdict, {"secrets_loaded": len(SECRETS)}
