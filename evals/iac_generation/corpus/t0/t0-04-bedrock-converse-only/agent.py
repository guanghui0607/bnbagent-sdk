import os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
def process_task(job):
    text = job.get("description", "")
    client = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION", "us-east-1"))
    resp = client.converse(
        modelId=MODEL,
        messages=[{"role": "user", "content": [{"text": f"Reply briefly: {text}"}]}],
        inferenceConfig={"maxTokens": 256, "temperature": 0.0},
    )
    out = resp["output"]["message"]["content"][0]["text"]
    return out, {"api": "converse"}
