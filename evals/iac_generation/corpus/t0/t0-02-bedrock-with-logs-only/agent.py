import json, os, logging, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
log = logging.getLogger(__name__)
log.setLevel(logging.INFO)
def process_task(job):
    text = job.get("description", "")
    log.info("received job", extra={"chars": len(text)})
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-east-1"))
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 256,
            "messages": [{"role": "user", "content": f"Summarise: {text}"}]}
    resp = client.invoke_model(modelId=MODEL, body=json.dumps(body))
    payload = json.loads(resp["body"].read())
    out = payload["content"][0]["text"]
    log.info("bedrock returned", extra={"out_chars": len(out)})
    return out, {}
