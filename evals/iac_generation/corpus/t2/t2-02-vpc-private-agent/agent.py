"""Egress is restricted to:
  - bedrock-runtime.us-west-2.amazonaws.com:443
  - api.binance.com:443
  - bsc-dataseed.binance.org:443
"""
import json, os, boto3, urllib.request
MODEL = "anthropic.claude-3-5-haiku-20241022-v1:0"
ALLOWED_HOSTS = ["api.binance.com","bsc-dataseed.binance.org"]
def fetch(url):
    assert any(h in url for h in ALLOWED_HOSTS), f"egress {url} blocked"
    return urllib.request.urlopen(url, timeout=5).read().decode()
def reason(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-west-2"))
    body={"anthropic_version":"bedrock-2023-05-31","max_tokens":256,
          "messages":[{"role":"user","content":prompt}]}
    r=c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    data = fetch("https://api.binance.com/api/v3/ticker/price?symbol=BNBUSDT")
    return reason(f"Given {data}, advise: {job['description']}"), {}
