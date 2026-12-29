# About
## What is this?
A repo containing some of my privately developed Yara rules.

## Why?
To contribute to the community.

## Can I use these rules?
Of course! That's why I created this repository.

You can use them in your detection systems. For example, [CAPE sandbox](https://github.com/kevoreilly/CAPEv2), [MalwareBazaar](https://bazaar.abuse.ch/), [UnPac.me](https://www.unpac.me/) and [VirusTotal](https://www.virustotal.com/) (must be logged in, signup is free) and others are using these rules. Furthermore, the rules can work natively with [AssemblyLine](https://www.cyber.gc.ca/en/tools-services/assemblyline) due to the CCCS Yara rule standard adoption.

For filesystem and process scanning instructions, see the [YARA Scanning Guide](./YARA%20Scanning%20Guide.md).

All rules are TLP:CLEAR, so you can use and distribute them freely. Please retain the meta. 

## Actions
There's two workflows running on this Github repository:

* [YARA-CI](https://yara-ci.cloud.virustotal.com/): runs automatically to detect signature errors, as well as false positives and false negatives.
* [Package Yara rules](https://github.com/bartblaze/Yara-rules/blob/master/.github/workflows/yara.yml): allows download of a complete rules file (all Yara rules from this repo in one file) for convenience.

This rules file, `rules.yar`, can be downloaded from the [Releases](https://github.com/bartblaze/Yara-rules/releases) section:

<img width="531" height="338" alt="image" src="https://github.com/user-attachments/assets/b8288575-5bb6-4dd8-a47a-16803f8d3f40" />


[![Package Yara Rules](https://github.com/bartblaze/Yara-rules/actions/workflows/yara.yml/badge.svg)](https://github.com/bartblaze/Yara-rules/actions/workflows/yara.yml)

## Help! A generic rule is hitting my software!
If one of the rules in the [generic](https://github.com/bartblaze/Yara-rules/tree/master/rules/generic) rules section hits on your software: this is not a false positive. It is simply an objective fact that, for example, your software has been compiled or wrapped using AutoIT. It equally does **not** mean your software is malicious. 

The Yara rules presented here do **not** influence antivirus detection results in any manner. If your software is detected by an antivirus or antimalware company, **you need to contact them directly**.

Note the `meta` section also mentions `category = "INFO"`, in which case it is a purely generic or informational rule.


## Minimum Yara version needed?
**v3.3.0** is minimally needed, as some rules may require a specific module. Note that it's recommended to always use the latest Yara version as found [here](https://github.com/VirusTotal/yara/releases).

## Do the rules work with YARA-X?
Yes. [Yara-X](https://github.com/VirusTotal/yara-x), a rewrite of Yara in Rust, can also be used to run the rules. Note that certain modules/imports such as pe have not been modified to work with Yara-X. **It is therefore recommended to use classic [Yara](https://github.com/VirusTotal/yara/releases) instead when using these rules**.

## Feedback?
If you discover an issue or improvement with one of the rules, feel free to submit a PR or open an Issue. I do not accept new rules however, only modifications to existing ones.

# Extra

## What is Yara?
From the official Github repo, https://github.com/VirusTotal/yara:
> YARA is a tool aimed at (but not limited to) helping malware researchers to identify and classify malware samples.

More information: https://yara.readthedocs.io/en/stable/index.html

## What is TLP?
> The Traffic Light Protocol (TLP) was created in order to facilitate greater sharing of information.

The rules in this repo are TLP:CLEAR (TLP:CLEAR was previously known as TLP:WHITE).
> Recipients may share this information without restriction. Information is subject to standard copyright rules.

More information: https://www.us-cert.gov/tlp

## Where can I find other open-source Yara rules?
InQuest has made a Github repo which contains a curated list of Yara rules: https://github.com/InQuest/awesome-yara.

## I still need help!

Contact me on Twitter / X: https://x.com/bartblaze or via the form on my blog: https://bartblaze.blogspot.com/. Ensure to review the [YARA Scanning Guide](./YARA%20Scanning%20Guide.md) as well.
