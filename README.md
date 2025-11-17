# ChainLnkFencing
Got bored one day wondering how much DLP can be done without any explict DLP program, dedicated SMEs, or any DLP-centric tooling. How can I make it so `all your passwords are belongs to us`?
### Problem
Users exist. Users have password(s). Users make plaintext repository for said password(s).
### Confounding Issue
DLP is lacking, underfunded, non-existant, or situationally blind.
### Solution
Rather than approach it as a DFIR or DLP problem, approach it from a SOC/IR/EDR-telemetry perspective. TL:DR; windows tracks the files you access by creating LNK files. Looking at names of the LNK files with EDR telemetry indicates (loosely) the presence of plaintext password caches. with some automation, we can see where the LNK files point, and then go grab those files in question.

If you have no data lifecycle management, no data classification, a lack of centralized and query-able cross-tool data, it may seem pointlessly manual to find plaintext passwords. But if you have EDR, it proves to be enough to find all sorts of password goodies. The core, and most useful, part of this project is the `Parse-LnkFiles.ps1`. The powershells script takes the ([[MS-SHLLINK]: Shell Link (.LNK) Binary File Format](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/16cb4ca1-9339-4d0c-a68d-bf1d6cc0f943)) and makes a nice JSON out of it. 

This project was built with [Crowdstrike's FalconPy](https://www.falconpy.io/). And while the implementation is specific, but I'll keep the principles general enough that it applies to other EDRs as well.

### Data LNK Files and Logging
In security, most tools log changes, not the state of the thing itself. Logs show a user was created/deleted, not a stateful representation of Active Directory. EDR is no different. You don't get the full tree of a users drive, but you'll see executables written and deleted, new file creations, etc. CrowdStrike offers a very specific and situationally useful log event for our purposes: `LnkFileWritten`. The name is self-explanatory, but the implicit part is Windows Explorer automatically generates LNK files as a quality of life feature! The Recent section under Home contains `filename.ext.lnk` for the various `filename.ext` files a user has recently touch.

<img width="400" height="307" alt="image" src="https://github.com/user-attachments/assets/b5109429-6014-4cf0-a5b7-ea5624dd7247" />

If a user creates `password.txt`, Windows Explorer makes `C:\Users\<user>\Appdata\Roaming\Microsoft\Windows\Recent\password.txt.lnk`, and CrowdStrike will log it with a corresponding LnkFileWritten event. Consequently, that old password file from five years ago that has sat there untouched has likely rolled off, and has no LNK file associated. This method will not find *stale* plaintext caches.

### Scoping
Lets go for the low-hanging fruit: LNK files containing 'password' in the name likely have contents relating to passwords. In CrowdStrike's Advanced Event Search, we can correlate Agent IDs (the unique identifier for the EDR agent, and its *mostly* synonymous with a host or computer name) with a user and LNK file.

```
#event_simpleName = LnkFileWritten
| FilePath = /^\\Device\\HarddiskVolume\d+\\Users\\[^\\]+\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\$/i
| FileName= /password/i
| regex(regex="^\\\\Device\\\\HarddiskVolume\\d+\\\\Users\\\\(?<UserName>[^\\\\]+)", field=FilePath)
| groupBy([aid, UserName, FileName])
```

The results can be exported to csv (default name is `(export.csv)`), and will look something like below:

| aid                              | UserName | FileName                         | _count |
| -------------------------------- | -------- | -------------------------------- | ------ |
| 01240a48512342c8a1465dfebe35c90c | Joe.Mom  | All_my_personal_data.xlsx.lnk    | 2      |
| 01f5839dd8b34663ad6bc691c5c6bd9a | JosephMo | Secret_Passwords.xlsx.lnk        | 3      |
| 021818ed10cd48199ce2bd185ece21e2 | Anjo-Dad | Pass Word Manager.docx.lnk       | 2      |
| ...                              | ...      | ...                              | ...    |

### Parsing a LNK File
A LNK file has five sections, with some being optional. 
- ShellLinkHeader
- LinkTargetIDList
- LinkInfo
- StringData
- ExtraData

I'm not going to delve much deeper into it here other than clarifying these five sections. Parse-LnkFiles handles all the heavy lifting and will traverse all folder locations matching `C:\Users\<user>\Appdata\Roaming\Microsoft\Windows\Recent\`. It generates a JSON representation of every LNK it finds. This is a bit data-heavy given we're looking for *\*password\** content, but this is quicker and easier than parameterizing it (maybe later I'll add it).


### CrowdStrike RTR
CrowdStrike's RealTime Response (RTR) gives blue-teamers a CLI to hosts via EDR agents in their environment. RTR also allows blue teamers to cache useful files to use in this CLI environment. Parse-LnkFiles.ps1 is meant to be hosted as an RTR Cloudfile. This allows us to make a simple wrapper function bulk-execute.py to pythonically call the Cloudfile, take the json output, and store it locally as `output.json`.

the result will be something like this. parsed_json will have a list of parsed LNK files as JSON.
```json
{
	"cloudfile": "Parse-LnkFiles",
	"script_args": "-noHex",
	"timeout_secconds": 300,
	"queued_for_offline": false,
	"targets": 123,
	"results": [
		{
			"<computer_name>":
				"aid": "string",
				"parsed_json": "list",
				"parse_error": "string",
				"raw_stdout": "string",
				"stderr": "string",
				"rtr_errors": "list"
		}
	]
}
```

For those of you with CrowdStrike and API keys, its as simple as feeding the export from above into the one-liner below.

```powershell
python .\bulk-execute.py [-k "falcon_client_id"] [-s "falcon_client_secret"] --csv export.csv [--timeout 600] -cloudfile Parse-LnkFiles --script_args -NoHex
```

The quick and dirty way to get an immediate ROI on this is to tabulate it to CSV and quickly identify what you want. Pandas is my personal go to.

```python
import json
import pandas as pd

with open('output.json', 'r') as f:
    j = json.load(f)

df = pd.read_json('output.json')[['results']]
df_ = pd.json_normalize(df['results'], record_path=['parsed_json'], meta=['aid'], errors='ignore')
df_.to_csv('output.csv', index=False)
```

Quick recap:
1. User creates a file
2. Explorer creates file.ext.lnk
3. The initial CrowdStrike query identifies file.ext.lnk as interesting
4. bulk-execute.py invokes Parse-LnkFiles.ps1 to JSON-ify file.ext.lnk
5. JSON/CSV output contains the target path to the file created in step 1

Now, finally, we know which files, on what hosts interests us. So we make another wrapper function `Get-HostFilesv2.py` to loop through file-host pairs and grab the goodies. 

```powershell
python .\Get-HostFilev2.py [-k "falcon_client_id"] [-s "falcon_client_secret"] --csv export.csv [--timeout 600] [--output-dir "."] [--poll-dir 2] [--debug]
```

You'll end up with a folder of 7z files with the naming convention of `[aid]-[timestamp].7z`. The world is your oyster, enjoy your new found treasure (and passwords).

### Conclusion
This is where the project (currently) ends. I've done this for 1-2 occassions to find all the interesting and fun things that are out there. In future, I'll probably augment, and likely refactor, the helper functions to provide more utility and stability. 

### Disclaimer
This project was for my personal amusement and vibes. Your mileage may vary. Do with it what you will.
<img width="301" height="168" alt="image" src="https://github.com/user-attachments/assets/b651cc5a-2a7b-4774-81ce-3fc69fb8681c" />
