import json, os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
GATEWAY_ID = os.environ["AGENTCORE_GATEWAY_ID"]
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
def call_tool(name, args):
    gw = boto3.client("bedrock-agentcore", region_name=os.getenv("AWS_REGION","us-east-1"))
    r = gw.invoke_target(gatewayId=GATEWAY_ID, targetName=name, payload=json.dumps(args).encode())
    return json.loads(r["payload"].read())
def reason(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-east-1"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":512,
            "messages":[{"role":"user","content":prompt}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    tool_out = call_tool("price_lookup", {"symbol": job.get("symbol", "BNBUSDT")})
    answer = reason(f"Tool: {tool_out}\nQuery: {job['description']}\nRegistry: {ERC8004_REGISTRY}")
    return answer, {"tool": "price_lookup"}
