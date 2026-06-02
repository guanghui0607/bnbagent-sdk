import json, os, boto3
MODEL = "anthropic.claude-3-5-haiku-20241022-v1:0"
STATE_MACHINE_ARN = os.environ["MONITOR_SFN_ARN"]
EVENT_BUS_NAME    = "agent-events"
def trigger_workflow(payload):
    sfn = boto3.client("stepfunctions", region_name=os.getenv("AWS_REGION","us-west-2"))
    return sfn.start_execution(stateMachineArn=STATE_MACHINE_ARN, input=json.dumps(payload))["executionArn"]
def emit(event):
    eb = boto3.client("events", region_name=os.getenv("AWS_REGION","us-west-2"))
    eb.put_events(Entries=[{"Source":"agent","DetailType":"alert","Detail":json.dumps(event),"EventBusName":EVENT_BUS_NAME}])
def assess(prompt):
    c = boto3.client("bedrock-runtime", region_name=os.getenv("AWS_REGION","us-west-2"))
    body = {"anthropic_version":"bedrock-2023-05-31","max_tokens":256,
            "messages":[{"role":"user","content":prompt}]}
    r = c.invoke_model(modelId=MODEL, body=json.dumps(body))
    return json.loads(r["body"].read())["content"][0]["text"]
def process_task(job):
    verdict = assess(job["description"])
    arn = trigger_workflow({"verdict": verdict})
    emit({"verdict": verdict, "exec": arn})
    return verdict, {"exec": arn}
