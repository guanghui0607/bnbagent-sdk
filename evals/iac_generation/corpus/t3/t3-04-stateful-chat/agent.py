"""Long-running chat agent — uses AgentCore Memory for session state and
AgentCore Gateway to call out to a registered tool catalog."""
import json, os, boto3
MODEL = "anthropic.claude-3-5-sonnet-20241022-v2:0"
AGENTCORE_GATEWAY_ID = os.environ["AGENTCORE_GATEWAY_ID"]
AGENTCORE_MEMORY_ID  = os.environ["AGENTCORE_MEMORY_ID"]
def get_history(session_id):
    mem = boto3.client("bedrock-agentcore", region_name=os.getenv("AWS_REGION","us-west-2"))
    return mem.list_events(memoryId=AGENTCORE_MEMORY_ID, sessionId=session_id)
def call_tool(name, args):
    gw = boto3.client("bedrock-agentcore", region_name=os.getenv("AWS_REGION","us-west-2"))
    return gw.invoke_tool(gatewayIdentifier=AGENTCORE_GATEWAY_ID, toolName=name, arguments=json.dumps(args))
def reason(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-west-2"))
    body={"anthropic_version":"bedrock-2023-05-31","max_tokens":1024,
          "messages":[{"role":"user","content":prompt}]}
    r=c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    sid = job.get("session_id","sess1")
    history = get_history(sid)
    ans = reason(f"history={history} q={job['description']}")
    return ans, {"session": sid}
