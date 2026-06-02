import json, os, boto3
MODEL = "anthropic.claude-3-5-haiku-20241022-v1:0"
BUCKET_RAW   = "agent-docs-raw"
BUCKET_OUT   = "agent-docs-summarised"
SPLIT_FN_ARN = os.environ["DOC_SPLIT_LAMBDA_ARN"]
def fetch(key):
    s3 = boto3.client("s3", region_name=os.getenv("AWS_REGION","us-west-2"))
    return s3.get_object(Bucket=BUCKET_RAW, Key=key)["Body"].read().decode()
def write_out(key, body):
    s3 = boto3.client("s3", region_name=os.getenv("AWS_REGION","us-west-2"))
    s3.put_object(Bucket=BUCKET_OUT, Key=key, Body=body.encode())
def split(payload):
    lam = boto3.client("lambda", region_name=os.getenv("AWS_REGION","us-west-2"))
    return json.loads(lam.invoke(FunctionName=SPLIT_FN_ARN, Payload=json.dumps(payload))["Payload"].read())
def summarise(text):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-west-2"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":512,
            "messages":[{"role":"user","content":f"Summarise: {text}"}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    doc = fetch(job["key"])
    chunks = split({"text": doc})["chunks"]
    outs = [summarise(c) for c in chunks]
    write_out(job["key"]+".summary.json", json.dumps(outs))
    return "ok", {"chunks": len(chunks)}
