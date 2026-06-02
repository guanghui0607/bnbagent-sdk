"""API-fronted agent — fronted by an HTTP API Gateway, calls a Lambda
backend, pulls credentials from Secrets Manager."""
import json, os, boto3, requests
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
API_GATEWAY_ID = os.environ["HTTP_API_ID"]
API_GATEWAY_URL = os.environ["HTTP_API_URL"]
BACKEND_FN = os.environ["BACKEND_LAMBDA_ARN"]
UPSTREAM_KEY_ID = "upstream/api-key"
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def load_key():
    sm = boto3.client("secretsmanager", region_name=_region())
    return sm.get_secret_value(SecretId=UPSTREAM_KEY_ID)["SecretString"]
def describe_api():
    apigw = boto3.client("apigatewayv2", region_name=_region())
    return apigw.get_api(ApiId=API_GATEWAY_ID)
def call_backend(payload):
    lam = boto3.client("lambda", region_name=_region())
    r = lam.invoke(FunctionName=BACKEND_FN, Payload=json.dumps(payload).encode())
    return json.loads(r["Payload"].read())
def forward_via_http(payload, key):
    return requests.post(API_GATEWAY_URL, json=payload,
                         headers={"x-api-key": key}, timeout=10).json()
def reason(prompt):
    br = boto3.client("bedrock-runtime", region_name=_region())
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 512,
            "messages": [{"role": "user", "content": prompt}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    api_meta = describe_api()
    key = load_key()
    plan = reason(job["description"])
    backend = call_backend({"plan": plan, "job": job})
    echo = forward_via_http({"plan": plan}, key)
    return plan, {"api_name": api_meta.get("Name"), "backend": backend,
                  "echo_status": echo.get("status"), "registry": ERC8004_REGISTRY}
