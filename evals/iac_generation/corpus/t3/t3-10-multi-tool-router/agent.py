"""Multi-tool router — Bedrock picks a route, then either invokes a
Lambda tool, kicks a Step Functions workflow, or queries the routing
table in DynamoDB."""
import json, os, time, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
ERC8004_REGISTRY = "0x9aA8C4E1B2F7d4F9e2C8a1B3D5E7F9A0c2B4D6E8"
ROUTE_TABLE = "ToolRouterRoutes"
TOOL_FN = os.environ["TOOL_LAMBDA_ARN"]
WORKFLOW_SM_ARN = os.environ["WORKFLOW_SM_ARN"]
def _region():
    return os.getenv("AWS_REGION", "us-east-1")
def lookup_route(intent):
    ddb = boto3.client("dynamodb", region_name=_region())
    r = ddb.get_item(TableName=ROUTE_TABLE, Key={"intent": {"S": intent}})
    return r.get("Item", {}).get("target", {}).get("S", "tool")
def record_route(intent, target):
    ddb = boto3.client("dynamodb", region_name=_region())
    ddb.update_item(TableName=ROUTE_TABLE, Key={"intent": {"S": intent}},
                    UpdateExpression="SET hits = if_not_exists(hits, :z) + :one, last = :t",
                    ExpressionAttributeValues={":z": {"N": "0"}, ":one": {"N": "1"},
                                               ":t": {"N": str(int(time.time()))}})
    return target
def call_tool(payload):
    lam = boto3.client("lambda", region_name=_region())
    return json.loads(lam.invoke(FunctionName=TOOL_FN, Payload=json.dumps(payload).encode())["Payload"].read())
def kick_workflow(payload):
    sf = boto3.client("stepfunctions", region_name=_region())
    return sf.start_execution(stateMachineArn=WORKFLOW_SM_ARN,
                              name=f"flow-{int(time.time())}",
                              input=json.dumps(payload))["executionArn"]
def classify(prompt):
    br = boto3.client("bedrock-runtime", region_name=_region())
    body = {"anthropic_version": "bedrock-2023-05-31", "max_tokens": 64,
            "messages": [{"role": "user", "content": f"Classify intent: {prompt}"}]}
    r = br.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"].strip()
def process_task(job):
    intent = classify(job["description"])
    target = lookup_route(intent)
    record_route(intent, target)
    if target == "workflow":
        out = {"exec": kick_workflow({"intent": intent, "job": job})}
    else:
        out = call_tool({"intent": intent, "job": job})
    return intent, {"target": target, "out": out, "registry": ERC8004_REGISTRY}
