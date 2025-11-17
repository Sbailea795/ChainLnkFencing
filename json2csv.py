
import json
import pandas as pd

with open('output.json', 'r') as f:
    j = json.load(f)
df = pd.read_json('output.json')[['results']]
df_ = pd.json_normalize(df['results'], record_path=['parsed_json'], meta=['aid'], errors='ignore')
df_.to_csv('output.csv', index=False)