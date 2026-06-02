import json, os, boto3
MODEL = "anthropic.claude-3-5-haiku-20241022-v1:0"
TABLE = "TradeJournal"
def get_secret(name):
    sm = boto3.client("secretsmanager", region_name=os.getenv("AWS_REGION","us-west-2"))
    return sm.get_secret_value(SecretId=name)["SecretString"]
def write_trade(item):
    ddb = boto3.client("dynamodb", region_name=os.getenv("AWS_REGION","us-west-2"))
    ddb.put_item(TableName=TABLE, Item={"trade_id":{"S":item["id"]},"ts":{"N":str(item["ts"])}})
def reason(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-west-2"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":512,
            "messages":[{"role":"user","content":prompt}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    api_key = get_secret("BINANCE_API_KEY")
    decision = reason(job["description"])
    write_trade({"id": job.get("id","x"), "ts": 1735689600})
    return decision, {"used_secret": "BINANCE_API_KEY"}
