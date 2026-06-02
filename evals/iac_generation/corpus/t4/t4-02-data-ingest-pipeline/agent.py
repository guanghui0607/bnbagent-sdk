import json, os, time, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
ACCOUNT = os.getenv("AWS_ACCOUNT_ID", "123456789012")
RAW_BUCKET = "ingest-raw-feed"
KB_ID = "DOCSKB12345"
PARSE_FN = "ingest-parse-document"
INGEST_TABLE = "IngestRunLog"
INGEST_SM = f"arn:aws:states:us-east-1:{ACCOUNT}:stateMachine:IngestPipeline"
EVENT_BUS = "ingest-events"
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def list_new_objects(prefix):
    s3 = boto3.client("s3", region_name=_region())
    r = s3.list_objects_v2(Bucket=RAW_BUCKET, Prefix=prefix)
    return [o["Key"] for o in r.get("Contents", [])]
def parse_document(key):
    lam = boto3.client("lambda", region_name=_region())
    r = lam.invoke(FunctionName=PARSE_FN, Payload=json.dumps({"bucket": RAW_BUCKET, "key": key}).encode())
    return json.loads(r["Payload"].read())
def kb_lookup(query):
    bar = boto3.client("bedrock-agent-runtime", region_name=_region())
    return bar.retrieve(knowledgeBaseId=KB_ID,
                        retrievalQuery={"text": query},
                        retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": 4}})
def summarize(text, context):
    br = boto3.client("bedrock-runtime", region_name=_region())
    prompt = f"Context:\n{context}\n\nSummarize:\n{text}"
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 800,
            "messages": [{"role": "user", "content": prompt}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def record_run(run_id, stats):
    ddb = boto3.client("dynamodb", region_name=_region())
    ddb.put_item(TableName=INGEST_TABLE,
                 Item={"run_id": {"S": run_id}, "ts": {"N": str(int(time.time()))},
                       "doc_count": {"N": str(stats["docs"])}, "registry": {"S": ERC8004_REGISTRY}})
def emit_completion(run_id, stats):
    eb = boto3.client("events", region_name=_region())
    eb.put_events(Entries=[{"Source": "ingest.pipeline", "DetailType": "IngestComplete",
                            "EventBusName": EVENT_BUS, "Detail": json.dumps({"run_id": run_id, **stats})}])
def kick_indexer(run_id):
    sf = boto3.client("stepfunctions", region_name=_region())
    sf.start_execution(stateMachineArn=INGEST_SM, name=f"index-{run_id}",
                       input=json.dumps({"run_id": run_id}))
def process_task(job):
    run_id = job.get("id", f"run-{int(time.time())}")
    keys = list_new_objects(job.get("prefix", "incoming/"))
    summaries = []
    for k in keys[:5]:
        parsed = parse_document(k)
        ctx = kb_lookup(parsed.get("title", ""))
        summaries.append(summarize(parsed.get("body", ""), json.dumps(ctx)))
    stats = {"docs": len(summaries)}
    record_run(run_id, stats)
    emit_completion(run_id, stats)
    kick_indexer(run_id)
    return summaries, {"run_id": run_id, "registry": ERC8004_REGISTRY}
