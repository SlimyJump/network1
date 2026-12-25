from datetime import datetime
import json
from pathlib import Path
import time
import torch
from transformers import AutoModelForImageTextToText, AutoProcessor


def sync_if_cuda() -> None:
    if torch.cuda.is_available():
        torch.cuda.synchronize()


def format_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def load_network_activity(json_path: Path, max_chars: int = 12000) -> str:
    raw_text = json_path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text)  # Validates that network_activity.json is valid JSON
    formatted = json.dumps(parsed, indent=2)
    if len(formatted) > max_chars:
        return formatted[:max_chars] + "\n... [truncated due to length]"
    return formatted


script_start_dt = datetime.now()
script_start_perf = time.perf_counter()
print(f"Start time: {format_ts(script_start_dt)}")

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "Qwen3.5-2B"
ACTIVITY_PATH = BASE_DIR / "network_activity.json"

network_data = load_network_activity(ACTIVITY_PATH)

dtype = torch.float16 if torch.cuda.is_available() else torch.float32

load_start_perf = time.perf_counter()
processor = AutoProcessor.from_pretrained(MODEL_PATH, local_files_only=True)
model = AutoModelForImageTextToText.from_pretrained(
    MODEL_PATH,
    dtype=dtype,
    device_map="auto",
    max_memory={0: "3200MiB", "cpu": "12GiB"},
    low_cpu_mem_usage=True,
    local_files_only=True,
    use_kernels=False,
).eval()
sync_if_cuda()
load_elapsed = time.perf_counter() - load_start_perf

prompt = (
    "Analyze the following network_activity.json data and determine if there is any "
    "potentially malicious network activity (such as suspicious external IPs or domains, "
    "unusual ports, port scanning, data exfiltration, beaconing, or anomalous traffic). "
    "Summarize the pid_checks array in plain language: report how many unique PIDs were "
    "checked, which were still running, which had an image path verified, which had exited, "
    "and which could not be checked. Connect each PID to its captured process name and path "
    "when available. Explain that these checks happened after capture and are not a malware verdict. "
    "Then list suspicious network entries with reasons, or state if no clear malicious activity is found.\n\n"
    f"```json\n{network_data}\n```"
)

messages = [
    {
        "role": "user",
        "content": [
            {"type": "text", "text": prompt},
        ],
    }
]

inputs = processor.apply_chat_template(
    messages,
    tokenize=True,
    add_generation_prompt=True,
    return_dict=True,
    return_tensors="pt",
).to(model.device)

input_len = inputs["input_ids"].shape[-1]

gen_start_perf = time.perf_counter()
with torch.inference_mode():
    outputs = model.generate(
        **inputs,
        max_new_tokens=512,
        temperature=0.3,
        top_p=0.9,
    )
sync_if_cuda()
gen_elapsed = time.perf_counter() - gen_start_perf

generated_ids = outputs[0][input_len:]
response = processor.decode(generated_ids, skip_special_tokens=True)

script_end_dt = datetime.now()
total_elapsed = time.perf_counter() - script_start_perf

print("\n--- Network Activity Analysis ---")
print(response)
print("\n--- Timing ---")
print(f"Start time:      {format_ts(script_start_dt)}")
print(f"End time:        {format_ts(script_end_dt)}")
print(f"Model load time: {load_elapsed:.2f}s")
print(f"Generation time: {gen_elapsed:.2f}s")
print(f"Total elapsed:   {total_elapsed:.2f}s")
