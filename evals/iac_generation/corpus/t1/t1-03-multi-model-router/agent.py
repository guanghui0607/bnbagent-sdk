import json, os, boto3
FAST  = "anthropic.claude-3-5-haiku-20241022-v1:0"
SMART = "anthropic.claude-3-5-sonnet-20241022-v2:0"
DEEP  = "anthropic.claude-3-opus-20240229-v1:0"
def call(model, prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-west-2"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":1024,
            "messages":[{"role":"user","content":prompt}]}
    r = c.invoke_model(modelId=model, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    tier = job.get("tier","fast")
    model = {"fast":FAST,"smart":SMART,"deep":DEEP}[tier]
    return call(model, job["description"]), {"model": model}
