"""Scheduled data-puller — Bedrock plans the run, kicks a Step Functions
ETL, drops a manifest into S3, and signals completion to EventBridge."""
import json, os, time, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
ETL_SM_ARN = os.environ["ETL_STATE_MACHINE_ARN"]
MANIFEST_BUCKET = "cron-puller-manifests"
EVENT_BUS = "cron-puller-events"
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def write_manifest(key, body):
    s3 = boto3.client("s3", region_name=_region())
    s3.put_object(Bucket=MANIFEST_BUCKET, Key=key, Body=body.encode())
def list_recent(prefix):
    s3 = boto3.client("s3", region_name=_region())
    r = s3.list_objects_v2(Bucket=MANIFEST_BUCKET, Prefix=prefix)
    return [o["Key"] for o in r.get("Contents", [])]
def kick_etl(payload):
    sf = boto3.client("stepfunctions", region_name=_region())
    return sf.start_execution(stateMachineArn=ETL_SM_ARN,
                              name=f"pull-{int(time.time())}",
                              input=json.dumps(payload))["executionArn"]
def emit_done(detail):
    eb = boto3.client("events", region_name=_region())
    eb.put_events(Entries=[{"Source": "agent.cron", "DetailType": "PullCompleted",
                            "EventBusName": EVENT_BUS, "Detail": json.dumps(detail)}])
def plan(prompt):
    br = boto3.client("bedrock-runtime", region_name=_region())
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 512,
            "messages": [{"role": "user", "content": prompt}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    instructions = plan(job["description"])
    recent = list_recent(job.get("prefix", "daily/"))
    arn = kick_etl({"plan": instructions, "since": recent[-1] if recent else None})
    write_manifest(f"runs/{int(time.time())}.json", json.dumps({"plan": instructions, "exec": arn}))
    emit_done({"exec": arn, "registry": ERC8004_REGISTRY})
    return instructions, {"exec": arn, "registry": ERC8004_REGISTRY}
