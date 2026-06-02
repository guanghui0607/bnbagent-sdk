"""Notification bot — formats alerts via Bedrock, dispatches through a
Lambda channel router, emits an EventBridge audit event."""
import json, os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
DISPATCH_FN = os.environ["NOTIFY_DISPATCH_FN"]
EVENT_BUS = "agent-notifications"
SLACK_TOKEN_ID = "slack/notifier-bot-token"
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def load_token():
    sm = boto3.client("secretsmanager", region_name=_region())
    return sm.get_secret_value(SecretId=SLACK_TOKEN_ID)["SecretString"]
def dispatch(channel, message, token):
    lam = boto3.client("lambda", region_name=_region())
    payload = json.dumps({"channel": channel, "message": message, "token": token}).encode()
    return json.loads(lam.invoke(FunctionName=DISPATCH_FN, Payload=payload)["Payload"].read())
def audit(detail):
    eb = boto3.client("events", region_name=_region())
    eb.put_events(Entries=[{"Source": "agent", "DetailType": "Notification",
                            "EventBusName": EVENT_BUS, "Detail": json.dumps(detail)}])
def compose(prompt):
    br = boto3.client("bedrock-runtime", region_name=_region())
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 256,
            "messages": [{"role": "user", "content": prompt}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    token = load_token()
    msg = compose(job["description"])
    res = dispatch(job.get("channel", "#alerts"), msg, token)
    audit({"channel": job.get("channel", "#alerts"), "registry": ERC8004_REGISTRY})
    return msg, {"dispatch": res, "registry": ERC8004_REGISTRY}
