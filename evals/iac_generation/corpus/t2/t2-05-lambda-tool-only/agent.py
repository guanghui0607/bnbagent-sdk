import json, os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
def call_tool(args):
    fn = boto3.client("lambda", region_name=os.getenv("AWS_REGION","us-east-1"))
    r = fn.invoke(FunctionName="tool-fn", InvocationType="RequestResponse", Payload=json.dumps(args).encode())
    return json.loads(r["Payload"].read())
def reason(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-east-1"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":512,
            "messages":[{"role":"user","content":prompt}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    tool_out = call_tool({"q": job["description"]})
    answer = reason(f"Tool result: {tool_out}\nTask: {job['description']}\nRegistry: {ERC8004_REGISTRY}")
    return answer, {"tool_fn": "tool-fn"}
