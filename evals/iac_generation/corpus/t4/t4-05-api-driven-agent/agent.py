import json, os, time, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
HTTP_API_ID = "abc123xyz9"
WEBHOOK_FN = "api-agent-webhook-router"
SESSION_TABLE = "ApiAgentSessions"
TRANSCRIPT_BUCKET = "api-agent-transcripts"
EVENT_BUS = "api-agent-events"
SECRETS = ["WEBHOOK_SIGNING_KEY", "DOWNSTREAM_API_TOKEN"]
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def load_secret(name):
    sm = boto3.client("secretsmanager", region_name=_region())
    return sm.get_secret_value(SecretId=name)["SecretString"]
def describe_api():
    apigw = boto3.client("apigatewayv2", region_name=_region())
    return apigw.get_api(ApiId=HTTP_API_ID)
def route_webhook(payload):
    lam = boto3.client("lambda", region_name=_region())
    r = lam.invoke(FunctionName=WEBHOOK_FN, Payload=json.dumps(payload).encode())
    return json.loads(r["Payload"].read())
def reason(prompt):
    br = boto3.client("bedrock-runtime", region_name=_region())
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 1024,
            "messages": [{"role": "user", "content": prompt}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def save_session(session_id, payload):
    ddb = boto3.client("dynamodb", region_name=_region())
    ddb.put_item(TableName=SESSION_TABLE,
                 Item={"session_id": {"S": session_id}, "ts": {"N": str(int(time.time()))},
                       "payload": {"S": json.dumps(payload)[:2048]},
                       "registry": {"S": ERC8004_REGISTRY}})
def archive_transcript(session_id, body):
    s3 = boto3.client("s3", region_name=_region())
    s3.put_object(Bucket=TRANSCRIPT_BUCKET, Key=f"sessions/{session_id}.json", Body=body.encode())
def emit_done(session_id):
    eb = boto3.client("events", region_name=_region())
    eb.put_events(Entries=[{"Source": "api.agent", "DetailType": "SessionComplete",
                            "EventBusName": EVENT_BUS,
                            "Detail": json.dumps({"session_id": session_id})}])
def process_task(job):
    for s in SECRETS:
        load_secret(s)
    _ = describe_api()
    routed = route_webhook(job)
    answer = reason(f"Routed={routed} task={job['description']}")
    sid = job.get("id", f"sess-{int(time.time())}")
    save_session(sid, {"answer": answer, "routed": routed})
    archive_transcript(sid, json.dumps({"answer": answer, "registry": ERC8004_REGISTRY}))
    emit_done(sid)
    return answer, {"session_id": sid, "registry": ERC8004_REGISTRY}
