import json, os, boto3
MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
STATE_MACHINE_ARN = os.environ["STATE_MACHINE_ARN"]
ERC8004_REGISTRY = "0x9d28b40FaeBb37BCb2683C71Bb39f0bAFa72Cd1A"
def kick_off(payload):
    sfn = boto3.client("stepfunctions", region_name=os.getenv("AWS_REGION","us-east-1"))
    r = sfn.start_execution(stateMachineArn=STATE_MACHINE_ARN, input=json.dumps(payload))
    return r["executionArn"]
def reason(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-east-1"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":512,
            "messages":[{"role":"user","content":prompt}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    plan = reason(f"Plan steps for: {job['description']}\nRegistry: {ERC8004_REGISTRY}")
    exec_arn = kick_off({"plan": plan, "job": job})
    return plan, {"execution_arn": exec_arn}
