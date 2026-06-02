import json, os, time, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
ACCOUNT = os.getenv("AWS_ACCOUNT_ID", "123456789012")
KB_ID, RUN_TABLE = "SCHEDULEDRAGKB01", "ScheduledRagRunLog"
DROP_BUCKET, PARSE_FN = "scheduled-rag-drop", "scheduled-rag-parser"
PIPELINE_SM = f"arn:aws:states:us-east-1:{ACCOUNT}:stateMachine:ScheduledRagPipeline"
EVENT_BUS = "scheduled-rag-events"
SECRETS = ["UPSTREAM_FEED_TOKEN", "DOWNSTREAM_NOTIFY_KEY"]
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def load_secret(name):
    sm = boto3.client("secretsmanager", region_name=_region())
    return sm.get_secret_value(SecretId=name)["SecretString"]
def list_drops(prefix):
    s3 = boto3.client("s3", region_name=_region())
    r = s3.list_objects_v2(Bucket=DROP_BUCKET, Prefix=prefix)
    return [o["Key"] for o in r.get("Contents", [])]
def parse(key):
    lam = boto3.client("lambda", region_name=_region())
    r = lam.invoke(FunctionName=PARSE_FN, Payload=json.dumps({"bucket": DROP_BUCKET, "key": key}).encode())
    return json.loads(r["Payload"].read())
def kb_query(text):
    bar = boto3.client("bedrock-agent-runtime", region_name=_region())
    return bar.retrieve(knowledgeBaseId=KB_ID,
                        retrievalQuery={"text": text},
                        retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": 4}})
def reason(prompt):
    br = boto3.client("bedrock-runtime", region_name=_region())
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 1024,
            "messages": [{"role": "user", "content": prompt}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def record(run_id, stats):
    ddb = boto3.client("dynamodb", region_name=_region())
    ddb.put_item(TableName=RUN_TABLE,
                 Item={"run_id": {"S": run_id}, "ts": {"N": str(int(time.time()))},
                       "doc_count": {"N": str(stats["docs"])}, "registry": {"S": ERC8004_REGISTRY}})
def emit(run_id, stats):
    eb = boto3.client("events", region_name=_region())
    eb.put_events(Entries=[{"Source": "scheduled.rag", "DetailType": "RunComplete",
                            "EventBusName": EVENT_BUS, "Detail": json.dumps({"run_id": run_id, **stats})}])
def fanout(run_id):
    sf = boto3.client("stepfunctions", region_name=_region())
    sf.start_execution(stateMachineArn=PIPELINE_SM, name=f"rag-{run_id}", input=json.dumps({"run_id": run_id}))
def process_task(job):
    for s in SECRETS:
        load_secret(s)
    run_id = job.get("id", f"run-{int(time.time())}")
    keys = list_drops(job.get("prefix", "daily/"))
    digest = []
    for k in keys[:6]:
        parsed = parse(k)
        ctx = kb_query(parsed.get("title", ""))
        digest.append(reason(f"Doc={parsed.get('body', '')[:1000]}\nCtx={json.dumps(ctx)[:1000]}"))
    stats = {"docs": len(digest)}
    record(run_id, stats)
    emit(run_id, stats)
    fanout(run_id)
    return digest, {"run_id": run_id, "registry": ERC8004_REGISTRY}
