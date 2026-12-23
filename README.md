## Threat Detection and Incident Response (TDIR)
> Collection of notes, useful resources, list of tools and scripts related to threat detection, digital forensics and incident response.

### Table of Contents
- [I. Useful resources (ENISA, NIST, ANSSI, etc.)](#I-USEFUL-RESOURCES)
- [II. TDIR and DFIR Tools](#II-TDIR-and-DFIR-Tools)
- [III. MITRE ATTACK & DEFEND Frameworks](#III-MITRE-ATTACK--DEFEND-FRAMEWORKS)
- [IV. The Cyber Attack Kill Chain Model & Defense](#IV-The-Cyber-Attack-Kill-Chain-Model--Defense)
- [V. Threat Detection & Incident Response (TDIR) Methodology](#V-Threat-Detection--Incident-Response-TDIR)
- [VI. Cyber Crisis Management](#VI-Cyber-Crisis-Management)
- [VII. Security Operation Center (SOC)](#VII-SOC---Security-Operation-Center)
- [VIII. ISO/IEC 27035 — Information Security Incident Management](#VIII-ISOIEC-27035--Information-security-incident-management)
- [IX. Glossary of TDIR and DFIR terms and definitions](#IX-Glossary-of-TDIR-and-DFIR-terms-and-definitions)
- [X. Cybercrime Legislation Worldwide](#X-Cybercrime-Legislation-Worldwide)
- [XI. Cybercrime and Threat Actors](#XI-Cybercrime-and-Threat-Actors)

--------
### I. USEFUL RESOURCES
+ ENISA Publication  - [Good Practice Guide for Incident Management](https://www.enisa.europa.eu/sites/default/files/publications/Incident_Management_guide.pdf)
+ ENISA Publication - [Best Practices for Cyber Crisis Management](https://www.enisa.europa.eu/sites/default/files/2024-11/ENISA%20Study%20Best%20Practices%20Cyber%20Crisis%20Management.pdf)
+ NIST Publication - [Digital Forensics & Incident Response framework dedicated to Operational Technology](https://nvlpubs.nist.gov/nistpubs/ir/2022/NIST.IR.8428.pdf)
+ NIST Publication - [Computer Security Incident Handling Guide](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf)
+ NIST Publication - [Guide for Cybersecurity Event Recovery](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-184.pdf)
+ ISO/IEC 27035 (2020-2023+) - [Information Security Incident Management](https://www.iso27001security.com/html/27035)
+ MITRE - [ATT&CK® Framework](https://attack.mitre.org) - Globally-accessible knowledge base of adversary tactics and techniques based on real-world observations.
+ MITRE - [Enterprise Attack Excel matrix](https://attack.mitre.org/docs/enterprise-attack-v14.1/enterprise-attack-v14.1.xlsx) - This matrix covers the stages of a cyberattack lifecycle that occur after an exploit is initiated.
+ MITRE - [D3fend Matrix](https://d3fend.mitre.org) - A knowledge graph of cybersecurity countermeasures.
+ Tines - [SOC Automation Capability Matrix](https://tinesio.notion.site/4fd14ccf93e7408c8faf96c5aca8c3fd) - This matrix describes common activities which most SOC can automate.
+ ANSSI (French) - [Anticiper et gérer une crise Cyber](https://cyber.gouv.fr/anticiper-et-gerer-une-crise-cyber)
+ ANSSI (French) - [Organiser un exercice de gestion de crise cyber (Guide - v1.0)](https://cyber.gouv.fr/publications/organiser-un-exercice-de-gestion-de-crise-cyber)
+ ANSSI (French) - Piloter la remédiation d’un incident cyber - [Volet stratégique](https://cyber.gouv.fr/sites/default/files/document/20231218_Volet_strat%C3%A9gique_cyberattaquesetrem%C3%A9diation_v1g.pdf) - [Volet opérationnel](https://cyber.gouv.fr/sites/default/files/document/20231218_Volet_operationnel_cyberattaquesetremediation_a5_v1j.pdf) - [Volet technique](https://cyber.gouv.fr/sites/default/files/document/20231218_Volet_technique_cyberattaquesetremediation_a5_v1h.pdf)
+ GitHub - [Incident Response Methodologies](https://github.com/certsocietegenerale/IRM) - Incident Response Methodologies by CERT Societe Generale.
+ GitHub - [Awesome Incident Response](https://github.com/meirwah/awesome-incident-response/tree/master) - A curated list of tools and resources for security incident response and DFIR teams.
+ GitHub - [Awesome SOC](https://github.com/cyb3rxp/awesome-soc) - A collection of sources of documentation, as well as field best practices, to build/run a SOC
+ GitHub - [The Threat Hunter Playbook](https://threathunterplaybook.com/intro.html) - Community-driven, open source project to share detection logic, adversary tradecraft and resources to make detection development more efficient.
+ GitHub - [Awesome Yara rules](https://github.com/InQuest/awesome-yara) - A curated list of awesome YARA rules, tools, and people.
+ GitHub - [Sigma rules](https://github.com/SigmaHQ/sigma) - SIGMA rule repository (more than 3000 detection rules).
+ GitHub - [Sigma rules](https://github.com/The-DFIR-Report/Sigma-Rules/) - A collection of SIGMA rules from the 'The-DFIR-Report'.
+ GitHub - [Yara rules](https://github.com/The-DFIR-Report/Yara-Rules) - A collection of YARA rules from the 'The-DFIR-Report'.
+ Github - [Yara rules](https://github.com/malpedia/signator-rules) - A collection of YARA rules from 'Malpedia'.
+ Website - [Sigma rule convertor (Detection Studio)](https://detection.studio/) - Convert SIGMA rules to other detection rule syntaxes.
+ Website - [Splunk Detection Rules](https://research.splunk.com/detections/) - A collection of detection rules for Splunk.
+ Github - [Elastic Detection Rules](https://github.com/elastic/detection-rules/) - A collection of detection rules for Elastic.
+ Atomic Threat Coverage - [RE&CT Framework](https://atc-project.github.io/atc-react/) - The RE&CT Framework is designed for accumulating, describing and categorizing actionable Incident Response techniques.
+ Atomic Threat Coverage - [ATC](https://github.com/atc-project/atomic-threat-coverage) - Actionable analytics designed to combat threats (based on MITRE's ATT&CK framework) from Detection, Response, Mitigation and Simulation perspectives.
+ Microsoft - [Threat Intelligence community blog](https://aka.ms/threatintelblog)
+ AWS - [AWS Incident Response Playbook Samples](https://github.com/aws-samples/aws-incident-response-playbooks)
+ AWS - [AWS Customer Playbook Framework](https://github.com/aws-samples/aws-customer-playbook-framework) - This repository provides sample templates for security playbooks against various scenarios when using Amazon Web Services.
+ [Digital Forensics Discord Server](https://discord.com/servers/digital-forensics-427876741990711298) - This is a server for DFIR Professionals by DFIR Professionals. Community of 12,900+ working professionals from Law Enforcement, Private Sector, Students and Forensic Vendors.
+ List of Threat Actors: [MITRE - Adversary Groups](https://attack.mitre.org/groups/), [Mandiant - APT Groups](https://www.mandiant.com/resources/insights/apt-groups), [Crowstrike - Global Threat Landscape & Adversaries](https://www.crowdstrike.com/adversaries/)
+ DFIR reports - [Breach Report Collection](https://github.com/BushidoUK/Breach-Report-Collection) - A collection of companies that disclose adversary TTPs after they have been breached.
+ DFIR reports - [THE DFIR REPORT](https://thedfirreport.com) - Real intrusions by real attackers, the truth behind the intrusion.
+ DFIR news - [This week in4n6](https://thisweekin4n6.com) - Weekly roundup of Digital Forensics and Incident Response news.
+ Cyber Crime news - [Security Affairs](http://securityaffairs.co/wordpress/) - Blog that covers topics like Cyber Crime, Cyber Warfare, Hacktivism...
+ Threat Research & Intelligence - [CrowdStrike Counter Adversary Operations Blog](https://www.crowdstrike.com/en-us/blog/category.counter-adversary-operations/) - Blog that covers Threat Hunting and Intelligence, Cyber Crime, ...
+ Threat Research & Intelligence - [Palo Alto Networks Unit 42 Blog](https://unit42.paloaltonetworks.com/unit-42-all-articles/) - Threat research blog.
+ Threat Research & Intelligence - [Sekoia Threat Research Blog](https://blog.sekoia.io/category/threat-research/) - Threat research blog.
+ Threat Analysis - [Google Threat Analysis Group Blog](https://blog.google/threat-analysis-group/) - The latest on Google efforts to counter government-backed attacks.
+ Ransomware watch websites - [Ransomware.Live](https://www.ransomware.live) - [RansomWatch](https://ransomwatch.telemetry.ltd) 
+ Malpedia - [Malpedia website](https://malpedia.caad.fkie.fraunhofer.de/library) - Free online service created to help cybersecurity professionals quickly identify and analyze malware families by providing structured, curated information.

--------
### II. TDIR and DFIR TOOLS

#### 1. Community / Open-Source / Free Tools

+ Digital Forensics & Incident Response (Virtual Machine and tools)
  + [SANS - SIFT Workstation (Linux VM)](https://www.sans.org/tools/sift-workstation/) - The SIFT VM contains a collection of free and open-source incident response and forensic tools designed to conduct an in-depth forensic or incident response investigation.
  + [Mandiant FlareVM (Windows VM)](https://github.com/mandiant/flare-vm) - A collection of software installations scripts for Windows systems that allows you to easily setup and maintain a reverse engineering environment on a Windows VM.
  + [Kali Purple (Linux VM)](https://gitlab.com/kalilinux/kali-purple/documentation/-/wikis/home) - It is an extension of the Kali Linux distribution designed specifically for defensive security operations, focusing on threat detection, incident response, and threat intelligence. It contains numerous tools including SIEM, IDS/IPS, Forensics and Incident Response software.
  + [The Sleuth Kit (TSK) & Autopsy](https://sleuthkit.org) - The Sleuth Kit® is a collection of command line tools and a C library that allows you to analyze disk images and recover files from them. It is used behind the scenes in Autopsy and many other open source and commercial forensics tools.
  + [Velociraptor](https://docs.velociraptor.app) - Velociraptor is an advanced digital forensic and incident response tool that enhances your visibility into your endpoints. It is a tool for collecting host based state information using the Velociraptor Query Language (VQL) queries.
  + [GRR Rapid Response](https://grr-doc.readthedocs.io/en/latest/) - GRR Rapid Response is an incident response framework focused on remote live forensics.
  + [Volatility Framework](https://volatilityfoundation.org) - World’s most widely used memory forensics tool.

+ Threat Hunting & Logs search
  + GitHub - [Velociraptor](https://github.com/Velocidex/velociraptor) - Actively search for suspicious activities using Velociraptor's library of forensic artifacts.
  + GitHub - [GRR Rapid Response](https://github.com/google/grr) - Actively search for suspicious activities using the GRR Rapid Response framework.
  + GitHub - [Hayabusa](https://github.com/Yamato-Security/hayabusa) - It is a sigma-based threat hunting and fast forensics timeline generator for Windows event logs.
  + GitHub - [Chainsaw](https://github.com/WithSecureLabs/chainsaw) - Rapidly Search and Hunt through Windows Forensic Artefacts.
  + GitHub - [DeepBlueCLI](https://github.com/sans-blue-team/DeepBlueCLI) - DeepBlueCLI is a PowerShell module for threat hunting via Windows event logs.
  + GitHub - [FastFinder](https://github.com/codeyourweb/fastfinder) - A lightweight tool made for threat hunting, live forensics and triage on both Windows and Linux Platforms.
  + GitHub - [APT-Hunter](https://github.com/ahmedkhlief/APT-Hunter) - Threat Hunting tool for windows event logs (made with a purple team mindset) to detect APT movements hidden in the sea of windows event logs and to reduce the time to uncover suspicious activity.
  + GitHub - [Loki](https://github.com/Neo23x0/Loki) - Simple IOC and YARA Scanner.
  + Other - [Thor Lite](https://www.nextron-systems.com/thor-lite/) - Free IOC and YARA Scanner.

+ On-line Malware Analysis Platform & Sandbox
  + [Virustotal](https://www.virustotal.com/gui/home/upload) - Analyse suspicious files, domains, IPs and URLs to detect malware and other breaches, automatically share them with the security community.
  + [Joe Sandbox (Community)](https://www.joesandbox.com) - Analyzes potential malicious files & URLs on Windows/MacOS/Linux/Android/iOS providing comprehensive and detailed analysis reports.
  + [Hybrid-Analysis](https://www.hybrid-analysis.com) - Automated malware analysis service powered by Falcon sandbox.
  + [Metadefender](https://metadefender.opswat.com) - Malware analysis platform (Upload and scan your file for viruses with 38 anti-malware engines).
  + [Saferwall](https://saferwall.com) (https://github.com/saferwall/saferwall) -  Malware analysis platform allowing to analyze, triage and classify threats in just minutes.
  + [Threat Zone Scan Holistic](https://app.threat.zone/scan) - Malware analysis platform (Interactive Sandbox, Static Analyzer, Emulation).
  + [Valkyrie Comodo](https://valkyrie.comodo.com) - Valkyrie conducts several analysis using run-time behavior and hundreds of features from a file and based on analysis results can warn users against malware undetected by classic Anti-Virus products.
    
+ Malware Analysis Command-line Tools
  + GitHub - [Mandiant CAPA](https://github.com/mandiant/capa) - Capa detects capabilities in executable files. You run it against a PE, ELF, .NET module, shellcode file, or a sandbox report and it tells you what it thinks the program can do. 
  + GitHub - [PE-BEAR](https://github.com/hasherezade/pe-bear) - Portable Executable (PE) reversing tool with a friendly GUI which deliver fast and flexible “first view” for malware analyst.
  + GitHub - [PE-SIEVE](https://github.com/hasherezade/pe-sieve) - Scans a given process. Recognizes and dumps a variety of potentially malicious implants (replaced/injected PEs, shellcodes, hooks, in-memory patches)
  + GitHub - [System informer](https://github.com/winsiderss/systeminformer) - A free, powerful, multi-purpose tool that helps you monitor system resources, debug software and detect malware.
  + GitHub - [Moneta](https://github.com/forrest-orr/moneta) - Moneta is a live usermode memory analysis tool for Windows with the capability to detect malware IOCs
  + GitHub - [CyberChef](https://github.com/gchq/CyberChef) (https://gchq.github.io/CyberChef/) - The Cyber Swiss Army Knife. A web app for encryption, encoding, compression and data analysis.
  + GitHub - [CyberChef Recipes](https://github.com/mattnotmax/cyberchef-recipes) - A list of cyber-chef recipes and curated links.
  + GitHub - [De4dot](https://github.com/de4dot/de4dot) - It is an open source .NET deobfuscator and unpacker that will try its best to restore a packed and obfuscated assembly to almost the original assembly.
  + GitHub - [Themida Unpacker for .NET](https://github.com/cg10036/Themida-Unpacker-for-.NET) - Tool developed to quickly and easily unpack packed .NET files.

+ Security Information and Event Management (SIEM)
  + [Elastic Security (SIEM)](https://www.elastic.co/security) - Centralized logging, real-time analysis, and visualization of security events and logs from various sources within the network. The free and open solution delivers SIEM, endpoint security, threat hunting, cloud monitoring, and more. A paid subscription is needed to unlock advanced capabilities like XDR, automated response, and in-depth analytics.
  + [Wazuh (XDR-SIEM)](https://wazuh.com) - Free & open source platform (XDR-SIEM) used for threat prevention, detection, and response for endpoints & cloud workloads. It offers real-time correlation, context, response, and monitoring of security events and incidents across public, private, and on-premise environments.
  + [AlienVault OSSIM](https://cybersecurity.att.com/products/ossim) - OSSIM (Open Source Security Information Management / SIEM) includes asset discovery, vulnerability assessment, intrusion detection, behavioral monitoring, SIEM event correlation).
  
+ Intrusion Detection System (IDS)
  + GitHub - [OSSEC HIDS](https://github.com/ossec/ossec-hids) (https://www.ossec.net/) - Open Source Host-based Intrusion Detection System (HIDS) that performs log analysis, file integrity checking, policy monitoring, rootkit detection, real-time alerting and active response.
  + GitHub - [Zeek](https://github.com/zeek/zeek) - Zeek is a powerful network analysis framework that is much different from the typical IDS you may know. 

+ Endpoint Detection and Response (EDR)
  + GitHub - [Open EDR](https://github.com/ComodoSecurity/openedr) - Free and Open-Source Endpoint Detection and Response (EDR) Platform (www.comodo.com).
  + [Elastic Security for Endpoint (Community)](https://www.elastic.co/fr/downloads) - A community version of Elastic Security is available.
  + [Elastic Detection Rules Explorer](https://elastic.github.io/detection-rules-explorer/) - Elastic Security detection rules help users to set up and get their detections and security monitoring going as soon as possible. 
  + GitHub - [Elastic Detection Rules](https://github.com/elastic/detection-rules) - Rules for Elastic Security's detection engine.
  + Other
    + GitHub - [Sysmon EDR](https://github.com/ion-storm/sysmon-edr) - Sysmon EDR POC Build within Powershell to prove ability.
    + GitHub - [Whids](https://github.com/0xrawsec/whids) - Open Source EDR for Windows.

+ Adversary Emulation
  + GitHub - [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) - Atomic Red Team™ is a library of tests mapped to the MITRE ATT&CK® framework. Security teams can use Atomic Red Team to quickly, portably, and reproducibly test their environments.
  + GitHub - [Atomic Red Team (PowerShell)](https://github.com/redcanaryco/invoke-atomicredteam) - Invoke-AtomicRedTeam is a PowerShell module to execute tests as defined in the atomics folder of Red Canary's Atomic Red Team project.
  + GitHub - [MITRE Caldera™](https://github.com/mitre/caldera) - A cyber security platform designed to easily automate adversary emulation, assist manual red-teams, and automate incident response (built on the MITRE ATT&CK™ framework).
  + GitHub - [APTSimulator](https://github.com/NextronSystems/APTSimulator) - Windows Batch script that uses a set of tools and output files to make a system look as if it was compromised.

#### 2. Commercial products

+ Endpoint Detection and Response (EDR)
  + CrowdStrike EDR
  + Cortex EDR/XDR (Palo Alto Networks)
  + Microsoft Defender for Endpoint (EDR)
  + Elastic Security for Endpoint Pro (EDR)
  + Cybereason EDR
  + SentinelOne EDR
  + Carbon Black EDR (VMware)
  + Cynet 360 AutoXDR
  + Trend Micro Vision One
  + WatchGuard EDR
  + ...
    
  Useful GitHub project: [EDR Telemetry](https://github.com/tsale/EDR-Telemetry) - This project aims to compare and evaluate the telemetry of various EDR products.

+ Security Information and Event Management (SIEM) 
  + Microsoft Azure Sentinel SIEM
  + Splunk Enterprise Security 
  + Elastic Security for SIEM
  + IBM QRadar SIEM
  + ArcSight Enterprise Security Manager
  + LogRhythm SIEM
  + LogPoint SIEM
  + Securonix SIEM
  + McAfee Enterprise Security Manager
  + ...

+ Computer Forensics investigation software
  + EnCase Forensic
  + Forensic ToolKit (FTK)
  + X-Ways forensic suite

--------
### III. MITRE ATTACK & DEFEND FRAMEWORKS

#### 1. MITRE ATTACK Framework

+ MITRE ATT&CK® is a globally-accessible knowledge base of adversary tactics and techniques based on real-world observations. 
  It documents common tactics, techniques, and procedures (TTPs) that advanced persistent threats use against Windows enterprise networks.
  
+ The ATT&CK knowledge base is used as a foundation for the development of specific threat models and methodologies in the private sector,
  in government, and in the cybersecurity product and service community.

+ Tactics, Techniques, and Procedures (TTPs) 
  + TACTICS represent the “why” of an ATT&CK technique or sub-technique. 
    It is the adversary’s tactical goal: the reason for performing an action. For example, an adversary may want to achieve credential access.
  
  + TECHNIQUES represent “how” an adversary achieves a tactical goal by performing an action. 
    For example, an adversary may dump credentials to achieve credential access.
  
  + PROCEDURES are the specific implementation the adversary uses for techniques or sub-techniques. 
    For example, a procedure could be an adversary using PowerShell to inject into lsass.exe to dump credentials by scraping LSASS memory on a victim.
    Procedures are categorized in ATT&CK as the observed in the wild use of techniques in the "Procedure Examples" section of technique pages.

+ There are currently 14 Enterprise tactics (https://attack.mitre.org/tactics/enterprise/)

	|    ID   |   Name  | DESCRIPTION | 
	| :-----: | :-----: |  :-------:  |
	| TA0043  |  Reconnaissance  |  The adversary is trying to gather information they can use to plan future operations.  |  
	| TA0042  |  Resource Development  |  The adversary is trying to establish resources they can use to support operations.  |  
	| TA0001  |  Initial Access  |  The adversary is trying to get into your network.  |  
	| TA0002  |  Execution  |  The adversary is trying to run malicious code.  |  
	| TA0003  |  Persistence  |  The adversary is trying to maintain their foothold.  |  
	| TA0004  |  Privilege Escalation  |  The adversary is trying to gain higher-level permissions.  |  
	| TA0005  |  Defense Evasion  |  The adversary is trying to avoid being detected.  |  
	| TA0006  |  Credential Access  |  The adversary is trying to steal account names and passwords.  |  
	| TA0007  |  Discovery  |  The adversary is trying to figure out your environment.  |  
	| TA0008  |  Lateral Movement  |  The adversary is trying to move through your environment.  |  
	| TA0009  |  Collection  |  The adversary is trying to gather data of interest to their goal.  |  
	| TA0011  |  Command and Control  |  The adversary is trying to communicate with compromised systems to control them.  |  
	| TA0010  |  Exfiltration  |  The adversary is trying to steal data.  |  
	| TA0040  |  Impact  |  The adversary is trying to manipulate, interrupt, or destroy your systems and data.  |  

#### 2. MITRE DEFEND Framework

+ The MITRE D3FEND framework is an initiative developed to enhance cybersecurity defense mechanisms by creating a structured and comprehensive knowledge base of defensive cybersecurity techniques. It is designed to help cybersecurity professionals understand and counter adversary tactics and techniques by offering a catalog of defensive measures, specifically focused on mitigating potential cyber threats. 

+ The D3FEND matrix encodes a knowledge base of cybersecurity countermeasures using a semantic model and linked data. It aims to support queries, analysis, and automation of cyber defense solutions and threats.

+ It’s mission is to reduce the attack surface and improve an organization's security posture by offering real-world countermeasures based on adversary tactics and techniques.

+ There are currently 7 tactics in the D3FEND matrix (https://d3fend.mitre.org)
  
	|   Tactic   |   Tactic description  | Defensive technique  | 
	| :-----: | :-----: | :-----: |
	| 1. Model  |  The model tactic is used to apply security engineering, vulnerability, threat, and risk analyses to digital systems | Asset Inventory, Network Mapping, Operational Activity Mapping, System Mapping  |
	| 2. Harden  |  The harden tactic is used to increase the opportunity cost of computer network exploitation | Agent Authentication, Application Hardening, Credentials Hardening, Message Hardening, Platform Hardening, Source Code Hardening  |
	| 3. Detect  |  The detect tactic is used to identify adversary access to or unauthorized activity on computer networks | File Analysis, Identifier Analysis, Message Analysis, Network Traffic Analysis, Platform Monitoring, Process Analysis, User Behaviour Analysis  |
	| 4. Isolate  |  The isolate tactic creates logical or physical barriers in a system which reduces opportunities for adversaries to create further accesses | Access Mediation, Access Policy Administration, Execution Isolation, Network Isolation  |
	| 5. Deceive  |  The deceive tactic is used to advertise, entice, and allow potential attackers access to an observed or controlled environment | Decoy Environment,  Decoy Object  |
	| 6. Evict  |  The eviction tactic is used to remove an adversary from a computer network |  Credential Eviction, Object Eviction, Process Eviction  |
	| 7. Restore  |  The restore tactic is used to return the system to a better state |  Restore Access, Restore Object  |

--------
### IV. The Cyber Attack Kill Chain Model & Defense

+ Definition and Goals
  + The “Kill Chain” is a traditional warfare term most often used by the US Air Force in defining the command and control process for targeting 
and destroying enemy forces in order to make it most difficult for the enemy to continue in battle. 
  + Of late, Kill Chain has been applied by both the US Military and leading cyber threat defense teams at Mitre and Lockheed Martin to define 
a new defensive strategy for guarding against advanced persistent threats (APT) and other targeted cyber attacks.
  + In cyber attack, the “Kill Chain Defense” exploits the fact that a successful attack must complete all stages from planning and malware introduction 
to expansion and one or more command and control phases, until the target is identified, manipulated and ex-filtrated.  

+ Objective
  + The goal of a kill chain defense is to break one or more stages in the attack chain to stop the progress of the attack and force the opponent to start over. 
  + It is important to remember three things in this method:
    - the bad guy must make the entire chain work to succeed; 
    - you need only kill one link to stop them;
    - having detection and kill capability at each point in the enemy’s attack chain gives you the highest probability of success in this defense.	
  + The goal is to use the “kill chain” to help you develop capabilities that allow you to identify attacks earlier in the kill chain, rather than waiting for late-stage attacks to become apparent. In other words, develop capabilities that help you identify intrusions while they are still in phases 1, 2, or 3 – and the lower the number, the better.

+ The 7 "Kill Chain" phases
  + The intrusion kill chain breaks intrusions down into distinct phases, which are defined quite well in the Lockheed Martin paper:
	```
	🔹 Phase 1 - RECONNAISSANCE
	   ------------------------
	   ➤ The reconnaissance phase of a cyberattack is focused on learning as much as possible about the target.  
	     This can include the use of open-source intelligence (websites, social media, etc.) and active investigation of the target environment.  
	   ➤ Research, identification and selection of targets, often represented as crawling Internet websites such as conference proceedings and mailing lists
	     for email addresses, social relationships, or information on specific technologies. 
	    
	🔹 Phase 2 - WEAPONIZATION
	   -----------------------
	   ➤ The goal of the reconnaissance phase is to discover a potential attack vector, and weaponization is intended to develop a method of exploiting a 
	     discovered weakness. This may include development of custom malware, crafting a phishing email, etc.
	   ➤ Coupling a remote access trojan with an exploit into a deliverable payload, typically by means of an automated tool (weaponizer). 
	     Increasingly, client application data files such as Adobe Portable Document Format (PDF) or Microsoft Office documents serve as the weaponized deliverable. 
	
	🔹 Phase 3 - DELIVERY
	   ------------------
	   ➤ Transmission of the weapon to the targeted environment. 
	     The three most prevalent delivery vectors for weaponized payloads by APT actors, as observed by the Lockheed Martin Computer Incident Response Team (LM-CIRT)
	     for the years 2004-2010, are email attachments (phishing), websites, and USB removable media. 
	   ➤ The delivery stage involves setting up the target for exploitation. This could be as simple as clicking send on a phishing email or may involve 
	     a complicated process of getting the right person at the right place at the right time.  
	    
	🔹 Phase 4 - EXPLOITATION
	   ----------------------
	   ➤ The exploitation phase is when the attacker takes advantage of the discovered weakness to gain access to the target environment.  
	     This may involve exploiting a vulnerability in a webserver, a user enabling macros on a malicious document, etc.
	   ➤ After the weapon is delivered to victim host, exploitation triggers intruders’ code. Most often, exploitation targets an application or operating system
	     vulnerability, but it could also more simply exploit the users themselves or leverage an operating system feature that auto-executes code.
	
	🔹 Phase 5 - INSTALLATION
	   ----------------------
	   ➤ Installation of a remote access trojan or backdoor on the victim system allows the adversary to maintain persistence inside the environment.
	   ➤ One of the goals of a cyberattack is to gain a foothold on the target network. Once the identified vulnerability has been exploited, 
	     an attacker should be able to install and execute malware on the target system.
	  
	🔹 Phase 6 - COMMAND & CONTROL (C2)
	   --------------------------------
	   ➤ Typically, compromised hosts must beacon outbound to an Internet controller server to establish a C2 channel. 
	     APT malware especially requires manual interaction rather than conduct activity automatically. 
	     Once the C2 channel establishes, intruders have “hands on the keyboard” access inside the target environment.
	   ➤ A great deal of malware is designed to be interactive, receiving instructions from its creator and/or sending data to them.  
	     Establishing a channel for these communications is the next stage in the process.  
	  
	🔹 Phase 7 - Actions on Objectives
	   --------------------------------
	   ➤ Only now, after progressing through the first six phases, can intruders take actions to achieve their original objectives. 
	     Typically, this objective is data exfiltration which involves collecting, encrypting and extracting information from the victim environment; 
	     violations of data integrity or availability are potential objectives as well. 
	     Alternatively, the intruders may only desire access to the initial victim box for use as a hop point to compromise additional systems
	     and move laterally inside the network.
	```

--------
###  V. Threat Detection & Incident Response (TDIR)

> Nowadays companies are more exposed than ever to a vast array of cyber threats. From ransomware to crypto-mining malware, phishing emails to DDoS attacks, organizations constantly grapple with the challenge of identifying and responding to threats in real time. Failure to do so can result in data breaches, financial losses, damaged reputation, and regulatory fines.

#### PROCESS / METHODOLOGY

#### STEP 1. Preparation 

+ Define and implement a comprehensive incident response plan
  - An incident response plan is a set of instructions that help organizations respond to a security incident swiftly and effectively. This plan should outline the roles and responsibilities of all team members, detail the procedures for ingestion and troubleshooting, then responding to different types of incidents. It should provide guidelines for communicating with stakeholders during and after an incident, including lessons learned and process improvement along with potential tooling enhancement.
  - Having a comprehensive incident response plan in place can significantly reduce the time it takes to respond to a security incident, minimizing the damage and disruption it can cause. It can also help to ensure that all team members know what to do in the event of an attack, boosting the organization’s overall security posture.
  - A clearly communicated incident response plan is critical to an organization’s cyber resilience. By defining discrete steps across all response activities, the plan enables security teams to reduce business disruption and mitigate operational impact arising from security incidents.

+ Determine a clear escalation path
  - Establishing a clear escalation path is crucial for efficient threat response. When a potential threat is detected, the relevant information should be quickly escalated to the right personnel or team for further analysis and remediation.
  - The escalation path may vary depending on the severity of the threat, its potential impact, and the skills required to handle it. Some types of threat, if they are high-level in terms of potential impact for media or external awareness, should have an executive sponsor or contact for informing at speed.
  - A clear and well-documented escalation and communication path can speed up the response process and ensure threats are handled by the appropriate expertise.

+ Centralize the Incident Response Process
  + By using SIEM and SOAR solutions, we can more effectively correlate and analyze information from across our environment. When we are responding to an attack, logging into multiple tools slows down our investigation, giving attackers more opportunities to hide in our systems and networks. With all our monitoring and investigation in a centralized location, we can build workflows and processes that streamline activities, enabling us to contain, eradicate, and recover from the incident faster.

+ Identify attack scenarios, define relevant detection use cases and create high-fidelity risk-based alerts
  + Security operations centers (SOCs) commonly receive many more alerts than they can process, which results in time being wasted investigating false positives while true threats are overlooked. Threat detection tools must generate high-quality alerts with low false-positive rates to ensure that security teams are able to focus on real threats to the enterprise

+ Define Reporting Requirements
  + We should have well-defined processes for reporting to management after you recover impacted systems. As part of reviewing our incident response plan’s effectiveness, we should have metrics for how quickly and effectively we:
    + Detected the incident
    + Investigated the incident
    + Contained and eradicated the attacker
    + Recovered systems

+ Conduct regular TDIR testing and training
  - Regularly test your detection and response capabilities through purple and red teaming exercises.
  - Conduct training sessions for staff on the latest threats and response procedures to ensure everyone is prepared.
        
#### STEP 2. Proactive Threat Hunting (and Attack Surface Monitoring)
+ The second step involves monitoring the attack surface of an organization and actively looking for potential threats that could jeopardize an organization’s digital assets. Unlike traditional security measures that react to threats, proactive threat hunting seeks to identify threats before they cause damages.
+ Threat hunting requires acquiring and maintaining a deep understanding of the organization’s infrastructure, systems, and typical network behaviors. By knowing what’s normal, security teams can quickly spot any anomalies that could indicate a potential threat. It also involves staying updated on the latest threat intelligence externally, especially specific to your industry and geography, to anticipate new types of attacks.

+ Four threat-hunting methodologies exist
	```
	1. Structured hunting
	   ➤ Combining attacker tactics, techniques, and procedures (TTPs) with Indicators of Attack (IoA) often aligned to a known framework, like MITRE ATT&CK
	2. Unstructured hunting
	   ➤ Using a trigger event, like an Indicator of Compromise (IoC), to search logs for pre-detection and post-detection patterns
	3. Intel-based hunting
	   ➤ Initiating reactive hunting with inputs from IoCs, like hash values, domain names and networks, host artifacts, and IP addresses
	4. Hybrid hunting
	   ➤ Designing customized searches based on situational awareness that use structured, unstructured, and intel-based methodologies
	```
  
+ Benefits of proactively detecting threats
	```
	1. Reduce Risks          - Identify vulnerabilities and threats early, reducing the chances of a successful breach.
	2. Minimize Downtime     - Faster response times can lead to quicker recovery and reduced business disruption.
	3. Protect Assets        - Safeguard critical data and intellectual property from theft or damage.
	4. Stay Ahead of Threats - Continuously update threat intelligence to anticipate and prepare for emerging threats.
	5. Save Costs            - Preventing or swiftly addressing incidents can reduce the financial impact of data breaches.
	```
  
+ Threat Hunting Maturity model
  + Most organizations typically fall between levels 0 to 2. Success depends on aligning threat hunting with cyber threat intelligence and detection engineering, supported by clear metrics and leadership understanding.
  + Level 0:
    + Immature SOC with limited alert triage; threat hunting is generally not advised.
  + Level 1:
    + SOC has matured alert triage and sufficient controls; some time can be spent on threat hunting.
  + Level 2:
    + Dedicated hunting teams with limited intelligence consumption; hunting is mapped to business requirements.
  + Level 3:
    + Real-time defensive capabilities with extensive automation; able to handle new and novel threats.
  + Level 4:
    + Highly sophisticated SOC with broad visibility and data collection; commercial-grade cybersecurity detections.
  
  
+ Integrating Cyber Threat Intelligence (CTI) with Threat Hunting 
  + The main goal of Cyber Threat Intelligence (CTI) is to provide actionable data that enables new detections, prioritizes threat hunts, tunes controls, and supports informed risk decisions, giving your team a decision advantage.
  + Integrating CTI with threat hunting involves understanding your threat profile, developing hypotheses based on known threat actors and tactics, mapping these to frameworks like MITRE ATT&CK, and using telemetry sources such as EDR, SIEM, and network traffic to detect signs of compromise.
  + The process includes enriching findings with tools like sandboxes for malware analysis, then reporting and responding by documenting findings and creating detection rules, establishing a proactive and continuously improving security posture.
  + Below is a table summarizing the key points on integrating threat hunting with cyber threat intelligence (CTI). This structured approach helps create a proactive, continuously improving security posture by linking threat intelligence directly to threat hunting activities.
  
	| Step | Description | Tools/Frameworks Mentioned |
	|---------------------------|-------------------------------------------------------------------------------------------------|------------------------------------|
	| Threat Profile | Identify sources of threat intelligence such as threat actors, campaigns, TTPs, and IOCs. | MITRE ATT&CK framework |
	| Hypothesis Development | Formulate hypotheses based on known threat actor behaviors (e.g., APT29 using credential dumping).| |
	| Mapping to Framework | Align threat actors and TTPs to the MITRE ATT&CK framework for structured understanding. | MITRE ATT&CK |
	| Telemetry Collection | Gather data from telemetry sources like EDR, SIEM, and network traffic to detect signs of compromise.| EDR, SIEM, Network Traffic |
	| Enrichment | Analyze suspicious findings using sandbox tools for malware analysis. | Cuckoo, Anyrun |
	| Reporting and Response | Document findings with context, develop detection rules (e.g., RF signatures, firewall blocks), and respond.| Detection rules, Reporting tools |

  	  
+ Cyber Threat Intelligence (CTI) -  Reminder
  + Cyber Threat Intelligence (CTI) aims to provide actionable, relevant data to improve security operations.
  + A major challenge is data overload; filtering and prioritizing intelligence relevant to your organization is essential.
  + Building trust with partners and stakeholders is critical for sharing indicators of compromise (IOCs) and tactics, techniques, and procedures (TTPs).
  + Legal and compliance issues, especially cross-border data sharing restrictions, must be carefully managed.
  + Automation can help parse large volumes of data, reduce false positives, and deliver cleaner, actionable intelligence to analysts.
  + Continuous improvement and program maturity take time—expect to evolve your CTI program over months or years.
  + Prioritize intelligence that directly impacts your organization’s risk profile and validate the sources before use.
  + Embedding CTI into security workflows enhances operational effectiveness and enables faster, informed decision-making.
  + Integration with Security Orchestration, Automation, and Response (SOAR) tools helps act quickly on threat intelligence.
  + Feedback loops between incident response and CTI refinement are vital for maintaining accuracy and relevance.
  + Selecting CTI tools should balance budget, functionality, and organizational maturity; start simple and scale up.
  + Operational essentials include integrating CTI with SIEM systems and using intelligence to support threat hunting and detection engineering.
  
  
#### STEP 3. Incident Detection
+ The third step is the detection and identification of threats and anomalies at scale thanks to advanced security tools (e.g., SIEM, EDR, XDR, IPS, AV) that use both signature-based and behaviour-based detection methods and that perform log analysis and event correlation.
+ The main objectives are to:
  + detect threat actors' tactics, techniques, and procedures at the earliest stages of execution
  + trace the malicious activities to identify compromised assets and identify the malicious actor
  
+ Detection engineering
  + Detection engineering bridges cyber threat intelligence and SOC operations by designing and continuously improving security detections.
  + Its goal is to create high-fidelity alerts that proactively identify adversarial behavior and reduce attacker dwell time.
  + It codifies known attacker behaviors into automated, repeatable detection rules.
  + Detection engineering complements threat hunting, turning hunting insights into scalable operational detections.
  + Use case development ensures detections are relevant, reliable, maintainable, and aligned with business risk.
  + Detection rules are mapped to frameworks like MITRE ATT&CK for behavioral clarity and prioritization.
  + Tools involved include SIEM, XDR, SOAR, and AI-assisted detection platforms.
  + Continuous testing and validation against benign activities help reduce false positives.
  + Key metrics to measure effectiveness include MITRE coverage, data source breadth, hunting lifecycle time, and cloud hunting procedures.
  + The process closes the loop between detection, response, and continuous improvement, enhancing operational resilience.
  
#### STEP 4. Incident Investigation (Threat Analysis and Prioritization)
+ The fourth step is to prioritize and analyze the threats and anomalies that have been detected. Not all threats pose the same level of risk in terms of affect or impact to the organization, so it’s important to determine which ones need immediate attention. This step is crucial for devising an effective response strategy.
+ Analysis involves understanding the nature of the threat, its origin, its current reach and scope, and its potential trajectory.
+ Prioritization involves assessing the potential impact of the threat on the organization’s operations and data.
  
#### STEP 5. Containment
+ The objective of the fifth step is to contain and mitigate the damages that have already been caused.
+ The response could involve various actions such as:
  + lock compromised or malicious user/service/machine accounts
  + shut-down or isolate affected systems
  + block malicious external/internal IP addresses, domains and URLs
  + block malicious senders/domains on emails
  + quarantine files
  + disable system services
  + force an MFA check
  + rotate passwords
  + patch a vulnerability
  + ...
+ The cyber incident response plan should outline the containment procedure (playbook) that the CSIRT team must follow for each type of incidents / cyber attacks. 

#### STEP 6. Eradication
+ The objective of the sixth step is to eradicate the threat.
+ This step could involve various actions such as:
  + remove malicious user/service/machine accounts
  + remove malicious files, services, registry keys, ...
  + remove rogue network device
  + revoke authentication credentials (e.g. certificates, tokens, keys)
  + ...
+ The cyber incident response plan should outline the eradication procedure (playbook) that the CSIRT team must follow for each type of incidents / cyber attacks. 

#### STEP 7. Recovery and remediation
+ Recovery involves restoring business operations to normal, repairing any damage and addressing any residual effects of the threat.
+ This step could involve various actions such as:
  + restore data from backup tapes
  + recover lost data using forensic tools (if no backup)
  + reinstall software and systems from (safe) backup images
  + unlock legitimate user/service/machine accounts
  + application & systems hardening
  + patch vulnerabilitie
  + upgrade software and OS versions
  + ...
    
#### STEP 8. Lessons Learned
+ Learning involves conducting a post-incident analysis to understand what went wrong and how to prevent similar incidents in the future through process, technology and tools, and improved procedures.

#### Some best practices for effective TDIR

+ Define and assign clear Roles and Responsibilities
  + Cyber attacks disrupt IT services, but they’re more than just technical issues. Attacks impact everyone across the organization, so you should define the following roles and responsibilities:
    + IT Team: assessing severity, investigating incident, containing attack, recovering impacted systems, tracking and documenting activities
    + Human Resources: communicating with employees whose data has been impacted
    + Marketing or Communications: communicating across social media and responding to media requests
    + Senior Leadership: monitoring ongoing business impact and reviewing post-incident reports
    + Customer Support: handling incoming support tickets and updating customers during the incident

+ Proactive threat hunting
  - Actively look for potential threats that could jeopardize your organization’s digital assets. Unlike traditional security measures that react to threats, proactive threat hunting seeks to identify threats before they cause damage.

+ Implement continuous monitoring
  - Implement tools and solutions that provide real-time monitoring of networks, systems, and applications.
  - Continuous monitoring is crucial for effective threat detection and response. Organizations should monitor their systems and networks 24/7, using tools like SIEM and EDR to detect suspicious activities as soon as they occur.

+ Automate threat response
  - Automating threat response can help organizations quickly and effectively neutralize threats. This can involve using automated scripts to block malicious IP addresses, isolate affected systems, or execute other predefined response actions. Automation can also extend to the remediation process, such as automatically patching known vulnerabilities.
  - Advanced tools such as next-generation SIEM, and XDR systems can integrate with other security systems like security orchestration, automation, and response (SOAR) to automatically react to threats and anomalies they identify. 

+ Educate employees on cybersecurity to reduce human error and promote security awareness.
  
+ Threat Intelligence Integration
  - Leverage threat intelligence feeds to stay updated on the latest threat vectors and indicators of compromise.

+ Forensic Capabilities
  - Maintain capabilities to conduct digital forensics, helping to understand the scope and impact of an incident and to prevent future occurrences.

+ Conduct regular security assessemnts
  - Regular vulnerability assessments can help organizations identify security weaknesses (e.g., missing critical patches, default credentials) before a threat actor can exploit them. These assessments should be comprehensive, covering all aspects of the organization’s systems, applications, and networks.
  - Regular network and application penetration testing can help to uncover vulnerabilities that might not be visible during a vulnerability assessment. Penetration tests simulate real-world attacks, testing the organization’s defenses and providing insights into how well they can withstand an actual attack.

+ Network Segmentation
  - Use network segmentation to limit the spread of threats and contain incidents.

--------
### VI. Cyber Crisis Management

#### 1. Key Definitions
  + Cyber Crisis
    + A severe cyber incident that threatens business continuity, reputation, financial stability, or security. It requires extraordinary, coordinated measures beyond routine incident response. 
  + Cyber Crisis Management
    + The preparation and execution of strategies to address unexpected cyber events, minimize impact, maintain operations, and ensure clear communication. 
  + Crisis Unit
    + The strategic leadership team activated during a major cyber crisis. It includes the crisis leader, coordinator, and senior functional leads. Its purpose is to make decisions, set priorities, and provide governance.
  + Crisis Response Team
    + The operational execution team composed of technical, business, and support specialists who investigate, contain, and remediate the incident. They execute the strategy defined by the crisis unit.   
 + Crisis Center
   + The physical or virtual environment (war room, bridge, secure chat, dashboard) where the crisis unit and crisis response team coordinate actions, share information, and maintain a single source of truth.
  + Readiness–Response–Recovery Lifecycle
    + A holistic approach covering preparation, coordinated response, and post‑incident recovery and lessons learned.


#### 2. Roles & Responsibilities in Cyber Crisis Management

##### 2.1 CRISIS UNIT — Strategic Leadership Roles
  + Crisis Leader
    + Holds ultimate authority during the crisis; makes strategic decisions, sets priorities, approves major actions, and ensures alignment across all functions.
  + Crisis Coordinator
    + Manages the crisis process: opens the crisis center, organizes cadence, tracks actions, maintains documentation, and ensures information flow.
  + Executive Sponsor
    + Provides top‑level support, validates strategic decisions, and ensures resources and executive alignment.
  + Legal & Compliance Lead
    + Advises on regulatory obligations, breach notifications, evidence handling, and legal exposure.
  + Communications Lead
    + Manages internal and external messaging, stakeholder updates, and media handling.
  + Business Continuity Lead
    + Ensures continuity of critical operations and coordinates fallback procedures.
  + Risk & Audit Lead
    + Evaluates risk impact, validates control effectiveness, and supports post‑incident review.

##### 2.2 CRISIS RESPONSE TEAM — Operational Execution Roles
  + Technical Lead
    + Directs technical investigation, containment, eradication, and recovery.
  + SOC / Detection Analysts
    + Monitor, detect, and analyze malicious activity.
  + Forensics Specialists
    + Perform evidence collection, root‑cause analysis, and attack reconstruction.
  + IT Operations Lead
    + Manages infrastructure, system restoration, and operational recovery.
  + Cloud / Network Security Engineers
    + Implement containment, segmentation, and security controls.
  + Business Representatives
    + Provide operational impact insights and support prioritization.

##### 2.3 CRISIS CENTER — Coordination Environment Roles
  + Crisis Center Facilitator
    + Ensures the war room (physical or virtual) runs smoothly, manages tools, dashboards, and communication channels.
  + Scribe / Documentation Lead
    + Maintains the single source of truth, logs decisions, tracks actions, and timestamps events.
  + Information Manager
    + Validates incoming information, filters noise, and ensures accuracy before escalation.


#### 3. Cyber Crisis Team Methodology

  + Step 1. Preparation and Readiness  
     + Maintain crisis playbooks, train teams, validate contact lists, and ensure the crisis unit and response team understand their roles.
  + Step 2. Incident Detection & Escalation  
     + Monitor for anomalies, classify severity, and trigger escalation thresholds that determine whether the crisis unit must be activated.
  + Step 3. Activation of the Crisis Unit  
     + The crisis leader formally declares a crisis; the crisis coordinator initiates the activation protocol and mobilizes strategic leadership.
  + Step 4. Opening the Crisis Center  
     + Establish the operational environment (war room, virtual bridge, secure chat), confirm roles, set meeting cadence, and create the single source of truth.
  + Step 5. Initial Situation Assessment  
     + Determine scope, impact, affected systems, business implications, regulatory exposure, and potential escalation paths.
  + Step 6. Operational Response Execution  
     + The crisis response team investigates, contains, mitigates, and begins recovery actions under the strategic direction of the crisis unit.
  + Step 7. Cross‑Functional Coordination  
     + Align technical, legal, communications, HR, and business continuity actions; ensure decisions are logged and responsibilities are clear.
  + Step 8. Communication & Stakeholder Management  
     + Deliver validated updates to executives, employees, customers, regulators, and partners; maintain message discipline and avoid speculation.
  + Step 9. Recovery & Stabilization  
     + Restore systems safely, validate integrity, re‑enable services, and progressively return to normal operations while monitoring for reinfection.
  + Step 10. Closure of the Crisis Center  
     + Once stability is confirmed, the crisis leader declares the crisis over; the coordinator dissolves the crisis center, finalizes documentation, and transitions remaining tasks to BAU.
  + Step 11. Post‑Incident Review & Improvement  
     + Conduct a structured lessons‑learned session, analyze root causes, evaluate response effectiveness, and update crisis plans, controls, and training.

--------
### VII. SOC - Security Operation Center 

#### SOC Definition
  + A Security Operations Center (SOC) is a centralized unit within an organization responsible for monitoring, detecting, analyzing, and responding to cybersecurity incidents and threats.
  + It serves as a command center where security analysts and professionals work to ensure the security of the organization's information systems, networks, and data.
  + The SOC is equipped with technology, processes, and skilled personnel to actively defend against and mitigate potential cyber threats, as well as to maintain the overall security posture of the organization.
  + The target operational model of a SOC aims to establish a proactive, resilient, and agile security posture that can effectively defend against and respond to cyber threats while minimizing the impact of security incidents on the organization.
  
#### Common SOC Activities
  + Continuous Monitoring
    + The SOC maintains 24/7 monitoring of the organization's IT infrastructure, networks, and systems to detect and respond to security incidents in real time.
  + Incident Detection and Response
    + Rapid identification and analysis of security events and incidents, followed by appropriate response actions to mitigate and contain the impact of security breaches.
  + Incident Reporting and Analysis
    + Documenting and analyzing security incidents to understand their root causes, patterns, and trends, and using this information to improve security controls and incident response processes.
  + Threat Intelligence Integration
    + Incorporating threat intelligence feeds and data to stay informed about emerging cyber threats and to enhance the organization's ability to detect and respond to evolving attack techniques.
  + Proactive Threat Hunting
    + Actively seeking out and identifying potential security threats and vulnerabilities that may evade traditional security controls through proactive threat hunting initiatives.
  + Security Tool Management
    + Implementing and managing a suite of security tools, such as SIEM (Security Information and Event Management) systems, EDR (Endpoint Detection and Response) solutions, and other security technologies to support monitoring and incident response.
  + Collaboration and Communication
    + Facilitating effective communication and collaboration with internal teams, external partners, and stakeholders to coordinate incident response efforts and enhance overall security posture.
  + Training and Skill Development
    + Providing continuous training and skill development for SOC personnel to ensure they are equipped with the knowledge and expertise required to effectively manage security operations.
      
#### Common SOC Job Roles

  + SOC Manager
    + Oversees the overall operations of the SOC, including team management, resource allocation, and strategic decision-making to enhance security operations.
  + SOC Team Lead
    + Leads a team of analysts and engineers within the SOC, providing guidance, mentorship, and technical expertise to enhance the team's performance and effectiveness in handling security operations.
  + SOC Architect
    + Designs and implements the overall architecture and framework of the SOC, ensuring that it aligns with the organization's security objectives and industry best practices.
  + Security Operations Specialist
    + Provides specialized expertise in specific areas of security operations, such as network security, endpoint security, or threat intelligence analysis.
  + SOC Engineer
    + Designs, implements, and maintains the technical infrastructure and security tools within the SOC, ensuring the effectiveness of security monitoring and response capabilities.
  + SOC Analyst (Level 1)
    + Responsible for monitoring security events and alerts, analyzing potential security incidents (triage), and sometimes providing initial incident response.
 + Incident Responder / SOC Analyst (Level 2)
    + Engages in the immediate response to security incidents, containing and mitigating the impact of incidents as they occur, and leading post-incident analysis and remediation efforts.
    + Part of the Security Incident Response Team (SIRT) focused on responding to and managing security incidents, often involving coordination with external stakeholders and law enforcement.
  + Incident Responder / SOC Analyst (Level 3)
    + Conducts in-depth analysis of security threats, performs forensic investigations, and contributes to the development of security policies and procedures.
    + Part of the Security Incident Response Team (SIRT) focused on responding to and managing security incidents, often involving coordination with external stakeholders and law enforcement.
  + Threat Hunter
    + Proactively searches for and identifies advanced threats and vulnerabilities within the organization's environment that may evade traditional security measures.

#### Common SOC metrics and indicators

+ Tactical metrics
  + Tactical metrics like mean time to acknowledge (MTTA), incident closure rate, alert reopen rate, and events per analyst hour provide immediate visibility into SOC performance and help quickly identify areas needing adjustment.
  + Different dashboards should be designed for various roles (from analysts to senior leadership) to present relevant metrics clearly and effectively.
  + Managing analyst workload using approaches like the 30-30-30 rule (balancing triage, detection tuning, and threat hunting) helps reduce burnout and improves analyst retention and job satisfaction.

+ Operational metrics
  + Operational metrics like mean time to detect (MTTD), mean time to resolve (MTTR), false positive/negative rates, and incident escalation/closure rates are crucial for measuring the effectiveness of your security operations.
  + These metrics help leadership understand the performance and return on investment of security tools and personnel, supporting decisions on funding and process improvements.
  + Investing in analyst training, automation, and continuous monitoring of these metrics can improve SOC efficiency, reduce burnout, and enhance overall security posture.

+ Strategic metrics
  + Strategic metrics demonstrate how cybersecurity efforts reduce risk and improve resilience over time, helping communicate value to leadership in their language.
  + Using tiered funding requests and tools like SWOT analysis and strategy maps can effectively build business cases and prioritize security investments.
  + Clear, concise dashboards and reports aligned with business risk reduction enable quick, impactful communication with executives and boards, supporting better decision-making and program support.

+ Common SOC indicators 
  + Use Case coverage
    + % of detections mapped to the Mitre ATTACK framewok or Kill Chain
  + MTTD (Mean Time to Detect)
    + How quickly threats are detected.
    + Measures how long it takes for a team or automated monitoring tool to realize an incident or threat has occurred.
  + MTTA (Mean Time To Acknowledge)
    + How quickly an alert is acknowledged.
    + Measures how long it takes for the SOC analysts to acknowledge a new alert.
    + If you have high MTTA numbers, especially for critical incidents, it indicated that you've got issues, alert fatigue, ineffective processes etc.
  + MTTC (Mean Time to Contain)
    + How quickly the threat is contained after it has been identified.
    + Measures how quickly the SOC can limit the impact and prevent an incident from spreading.
  + MTTR (Mean Time to Repair / Recover / Respond / Resolve)
    + How quickly the incident is fully addressed.
    + Measures how long it takes to handle, fix, and recover from the problem after it happens.
  + Alerts by severity
    + Number of alerts categorised by criticality.
  + False Negative Rate (FNR - detection accuracy)
    + Percentage of actual threats/incidents that the SOC fails to detect.
    + Lower is better.
    + Formula: False Negatives ÷ (True Positives + False Negatives)
  + False Postive Rate (FPR)
    + False Positive Rate (FPR): Percentage of benign/non-threat events incorrectly flagged as threats.
    + Lower is better.
    + Formula: False Positives ÷ (True Negatives + False Positives)
  + True Postive Rate (TPR)
    + Percentage of actual threats that are correctly detected.
    + Higher is better.
    + Formula: True Positives ÷ (True Positives + False Negatives)
  + Cases Opened vs Closed
    + Measures incidents handling throughput and potential backlog.
  + Incident Escalation Rate
    + Incident Escalation Rate measures the percentage of security incidents that need to be escalated to a higher-tier analyst, specialist, or another team for further investigation or response (Level 1 > Level 2 > Level 3).
    + High rate: It may indicate complex incidents, insufficient Tier 1 analyst skills, poor alert/context quality, gaps in playbooks or automation.
    + Low rate: Can indicate effective Tier 1 investigation, but an extremely low rate isn't necessarily good, it could also mean analysts are failing to escalate serious incidents.
  + Incident Closure Rate
    + The percentage of security incidents resolved out of total time that's reported the incident within that specific time frame and the alert reopen rate.
    + Percentage of reported incidents that are successfully resolved.
    + Healthy range: 85–95%.
    + '> 90%: Indicates highly efficient cyber operations.
    + Track by incident type: Malware, phishing, DoS, etc., to identify which incidents take longer to resolve and allocate resources accordingly.
  + Alert/Incident reopen rate
  	+ That's the alerts that were closed but may have been reopened later potentially because of misclassification.
    + A strong indicator of investigation quality and operational maturity.
    + < 5%: Team is generally doing a good job identifying, classifying, and investigating cases upfront.
    + 5–10%: Indicates potential gaps or process issues.
    + '> 10%: Signals significant issues, such as insufficient analyst training or incomplete investigations. 
  + Log source health
    + Completeness and reliability of logs ingested in the SIEM.
  + Time spent per alert
    + Average time a SOC analyst spends investigating each alert.
  + Events per Analyst Hour (EPAH) - SOC analyst throughput
    + Measures analyst efficiency and workload.
    + Indicates analyst workload, staffing adequacy, and efficiency.
    + Calculation: Total events/alerts ÷ total analyst hours worked.
    + High EPAH: May indicate analysts are processing cases too quickly, increasing the risk of missed issues or mistakes.
    + Target range: 8–13 events per analyst hour generally suggests analysts have enough time for thorough investigations without being overwhelmed.
    + AI/ML impact: Use EPAH to identify where AI/ML can help and measure its impact after implementation.
    + Success indicator: AI/ML should ideally improve analyst capacity and be reflected in EPAH.
  + SOC staff turnover rate
    + Analyst attrition rate. Impacts operational knowledge and alert fatigue.
  + Risk Reduction Over Time
    + Measures whether cybersecurity efforts are effectively lowering risk and improving resilience.
  + Year-to-Year Trend Analysis
    + Tracks changes in security posture and risk metrics across years to show improvement or decline.
  + Detection Coverage vs. Threat Landscape
    + Assesses how well security controls cover the current threat environment.
  + Security Control Return on Investment (ROI)
    + Evaluates the effectiveness and value gained from cybersecurity investments.
  + Cost Per Incident
    + Measures the average financial impact of a security breach or incident.
  + Compliance Audit Success Rate
    + Tracks how often the organization meets regulatory and compliance requirements.
  + Business Key Performance Indicators (KPIs)
    + Aligns cybersecurity outcomes with broader business goals.
  + Time for Full Recovery
    + Measures how quickly the organization can resume normal operations after an incident, reflecting business resiliency.
  + Board-Level Risk Reporting Quality
    + Provides clear, concise risk information tailored for executive leadership and board members.

+ SOC Dashboard
  + It helps assess team maturity, incident-handling effectiveness, analyst workload and burnout risk.
  + Workload management: Monitor and balance analyst workloads; avoid having analysts handle incidents continuously without rotation or scheduling.
  + Dashboard design considerations:
    + Critical data
    + Clarity
    + Effectiveness
    + Data visualization
    + Real-time visibility
  + Tactical SOC Dashboard indicators:
    + MTTA
    + MTTA by type of alerts
    + Types of incidents
    + Events per Analyst (L1/L2/L3)
    + Incident Closure Rate
    + Case Re-open Rate
    + Case Reassignment Rate
    + Case Documentation Completion
  + Operational SOC Dashboard indicators:
    + MTTD
    + MTTC
    + MTTR
    + Incident Closure Rate
    + Incident Escalation Rate
    + <i/>Security metrics (simulated phishing, device patched, vuln remediation)</i>

    
#### Common SOC Challenges
  + Shortage of cybersecurity skills
    + Many SOC teams are understaffed and lack the advanced skills necessary to identify and respond to threats in a timely and effective manner. The (ISC)² Workforce Study estimated that the cybersecurity workforce needs to grow by 145% to close skills gap and better defend organizations worldwide.
  + Too many alerts
    + As organizations add new tools for threat detection, the volume of security alerts grows continually. With security teams today already inundated with work, the overwhelming number of threat alerts can cause threat fatigue. In addition, many of these alerts do not provide sufficient intelligence, context to investigate, or are false positives. False positives not only drain time and resources, but can also distract teams from real incidents.
  + Operational Overhead
    + Many organizations use an assortment of disconnected security tools. This means that security personnel must translate security alerts and policies between environments, leading to costly, complex, and inefficient security operations.

#### SOC 30/30/30 Rule
  + The SOC 30/30/30 rule is a workload-balancing approach designed to help prevent SOC analysts burnout:
    + 30% — Triage: Investigate and respond to high-fidelity signals.
    + 30% — Detection Engineering: Build, improve, and tune detection analytics.
    + 30% — Threat Hunting: Perform proactive threat hunting and retrospective analysis.
    + 10% — Sharpening the Saw: Training, learning, skills development, and staying current.
  + A mature SOC deliberately reserves time for improving detections, proactive hunting, and analyst development.

#### Cyber Fusion Center (CFC)
+ A Cyber Fusion Center (CFC) is an advanced cybersecurity operations center or next-generation SOC that integrates and aligns people, processes, and technologies to enhance the organization's ability to detect, respond to, and mitigate cyber threats and incidents. It is an evolution of the traditional Security Operations Center (SOC) and typically incorporates elements of threat intelligence, incident response, and proactive threat hunting in a collaborative and integrated environment.
+ The overarching goal of a Cyber Fusion Center is to foster a holistic, collaborative, and intelligence-driven approach to cybersecurity operations, enabling organizations to proactively identify, respond to, and mitigate cyber threats in an agile and integrated manner.

+ Key characteristics of a Cyber Fusion Center may include:
    + Integration of Threat Intelligence
      + CFCs leverage threat intelligence feeds and sources to stay informed about emerging cyber threats, threat actor behavior, and tactics, techniques, and procedures (TTPs).
    + Cross-Disciplinary Collaboration
      + CFCs promote collaboration among different cybersecurity functions, such as threat intelligence analysts, incident responders, forensic analysts, and security operations specialists, to share insights and improve the organization's security posture.
    + Proactive Threat Hunting
      + CFCs engage in proactive threat hunting activities to identify and neutralize potential threats that may evade traditional security controls, often using advanced analytics and machine learning techniques.
    + Advanced Incident Response Capabilities
      + CFCs are equipped with advanced incident response capabilities, including playbooks, automated response actions, and coordinated efforts to contain and remediate security incidents.
    + Real-Time Situational Awareness
      + CFCs provide real-time situational awareness by aggregating and correlating security events, logs, and alerts from various sources to identify patterns and potential security incidents.
    + Technology Integration
      + CFCs leverage advanced cybersecurity technologies, such as Security Information and Event Management (SIEM), Endpoint Detection and Response (EDR), and threat intelligence platforms, to support holistic monitoring and response capabilities.
    + Data-Driven Decision Making
      + CFCs emphasize data-driven decision-making processes, leveraging analytics and metrics to measure the effectiveness of security operations and incident response efforts.
  
#### Tools for building a modern SOC
+ Frameworks like SOC CMM, SWOT, and PEST help assess and improve SOC maturity by aligning people, processes, technology, business, and services.
  + SOC CMM (Capability Maturity Model):
    + This framework evaluates SOC maturity across five domains: people, process, technology, business, and services.
    + It helps organizations measure their current maturity level and identify areas for continuous improvement, ensuring that all aspects of the SOC work together effectively.
  + SWOT Analysis:
    + This tool assesses internal strengths and weaknesses (like strong detection engineering or data quality issues) and external opportunities and threats (such as advancing AI capabilities or adversarial AI risks).
    + When applied with AI in cybersecurity, it helps balance benefits and risks to guide strategic decisions.
  + PEST Analysis:
    + This framework examines external factors influencing the SOC—Political (regulations and compliance), Economic (budget constraints and breach costs), Societal (talent availability and remote work trends), and Technological (emerging AI tools and expanded attack surfaces).
    + It aids in strategic planning by understanding the broader environment impacting cybersecurity operations.
+ Effective change management is crucial, balancing incremental and transformational changes while reducing repetitive "keep the lights on" tasks through automation.
  + Effective change management in SOCs involves carefully balancing two types of change:
    + Incremental change: Small, gradual improvements that steadily enhance processes without disrupting daily operations.
    + Transformational change: Large-scale shifts in mission or structure, which are more challenging but necessary for major advancements.
  + A key goal is to reduce the repetitive "keep the lights on" (KTLO) tasks (routine work that consumes much of the team's time by automating these processes). This frees up resources to focus on more strategic, transformational work like threat hunting and advanced analysis.
+ Metrics and OKRs can track efficiency gains, such as reducing mean time to resolution, freeing up the team for advanced tasks like threat hunting.
+ Overcoming resistance to change involves understanding human behaviors and ensuring clear, consistent communication to align the team. Over-communicating ensures everyone understands the reasons for change, the benefits, and their role in it, helping align the team and reduce uncertainty.
  + Herding instinct: People tend to follow the majority, which can slow adoption if the group resists change.
  + Mental accounting: Different perceptions of cost depending on who pays can affect willingness to invest.
  + Overconfidence: Belief that "we've done it before, we can do it again" may resist new approaches.
  + Anchoring: Fixating on initial information can bias decisions.
  
#### Futur of SOCs and AI
+ The future of cybersecurity operations is increasingly shaped by artificial intelligence (AI), which goes beyond traditional security tools to transform how security operations centers (SOCs) function. Effective cybersecurity requires the integration of people, processes, and technology working cohesively. The industry is moving from reactive approaches to proactive security models where AI-driven SOC agents automate tasks such as triage, investigation, and response at machine speed. These AI agents mimic human decision-making logic rather than relying on static rules, enhancing efficiency while keeping human analysts essential for oversight and complex judgments.
+ AI significantly reduces the workload of Tier 1 analysts by handling up to 90% of triage tasks, allowing human experts to focus on strategic and complex investigations closer to command and control functions. This shift leads to a restructuring of SOC operational models around AI-first workflows that prioritize automation, analytics, detection, investigation, and then human intervention.
+ Cloud-native SOCs contribute further by reducing mean time to respond (MTTR) by up to 60%, while identity-centric security emerges as a new control plane for managing access and detecting misuse. Cloud-native SOCs and identity-centric security are becoming essential for faster response, better visibility, and controlling access.
  + Workforce transformation accompanies these technological advances; large manual teams evolve into smaller specialized groups where analysts serve as trust anchors ensuring accountability and ethical decision-making.
  + SOC maturity spans from reactive manual processes toward autonomous AI-driven operations. A practical action plan for organizations includes piloting AI triage capabilities, expanding them with governance frameworks, and deploying predictive AI SOC agents progressively over six months to two years. Overall, this section outlines a comprehensive roadmap for evolving SOCs responsibly with AI while emphasizing collaboration between humans and machines.

+ SOC evolution -> SOC maturity stages
  + Reactive: Manual processes with basic SIEM tools, mostly responding to alerts.
  + Defined: More structured processes and defined workflows (level two maturity).
  + Managed: Integrated systems and processes for better coordination.
  + Predictive: Use of AI-assisted detection and threat hunting to anticipate threats.
  + Autonomous: Implementation of generative AI with adaptive governance, enabling more automated and proactive defense.

> This progression reflects how SOCs evolve from manual, reactive teams to AI-empowered, proactive operations with a focus on automation, analytics, and human oversight. 

| Timeframe | Next Steps |
|----------------|-----------------------------------------------------------------------------------------------|
| Short-term | Pilot AI triage for about six months; focus on enrichment; ensure good governance and guardrails. |
| Mid-term | Expand AI capabilities over 6-18 months; maintain human-in-the-loop oversight; improve response accuracy and MTTR. |
| Long-term | Deploy AI SOC agents for predictive defense and adaptive governance (18 months to 2 years); implement governance models for risk and authority management. |
  
   
+ Defining AI SOC - A new operating model
  + Current state
    + Analysts -> Detection / Investigation / Response -> Analytics (AI/ML) -> Automation
  + Desirate state
    + Automation -> Analytics (AI/ML) -> Detection / Investigation / Response -> Analysts
        
	   
--------
### VIII. ISO/IEC 27035 — Information Security Incident Management

> The standard covers the processes for managing information security events, incidents and vulnerabilities.
Managing incidents effectively involves detective and corrective controls designed to recognize and respond to events and incidents, minimize adverse impacts,
gather forensic evidence (where applicable) and in due course ‘learn the lessons’ in terms of prompting improvements to the ISMS,
typically by improving the preventive controls or other risk treatments.

#### The standard lays out a process with 5 key stages:
+ Step 1 - Plan and prepare for handling incidents (e.g. prepare an incident management policy, form an Incident Response Team and establish a competent team to deal with incidents)
	   
+ Step 2 - Identify and detect potential security incidents through monitoring and report all incidents

+ Step 3 - Assess incidents and make decisions about how they are to be addressed (e.g. patch things up and get back to business quickly, or collect forensic evidences even if it delays resolving the issues)

+ Step 4 - Respond to the incident: contain, eradicate, recover from and forensically analyze the incident, where appropriate;

+ Step 5 - Learn and document key takeaways from every incident (more than simply identifying the things that might have been done better, this stage involves actually making changes that improve the processes)

--------
### IX. Glossary of TDIR and DFIR terms and definitions

+ DFIR - Digital Forensics & Incident Response
  + Digital Forensics and Incident Response (DFIR) teams are groups of people in an organization responsible for managing the response to a security incident, including gathering evidence of the incident, remediating its effects, and implementing controls to prevent the incident from recurring in the future.
  
+ TDIR - Threat Detection & Incident Response
  + Threat Detection & Incident Response (TDIR) refers to the processes, tools, and strategies used to identify, monitor, and analyze cybersecurity threats in real-time, and to respond to security incidents when they occur. While Threat Detection focuses on identifying malicious activities, abnormal behaviour or vulnerabilities within a system or a network, Incident Response is concerned with managing and mitigating the impact of a security breach or attack once detected.
 
+ Cyber Threats
  + The world of cybersecurity is constantly evolving, with new threats emerging every day. Understanding the different types of threats that exist is crucial for security teams to effectively protect their organizations.
  + Cyber threats can be separated into 2 main categories:
    + Common cyber threats including: data leakage, ransomware, crypto mining malware, distributed-denial-of-service (DDoS) attacks, etc.
    + Advanced persistent threats (APT) which are sophisticated cyber attacks that include long-term surveillance and intelligence gathering, punctuated by attempts to steal sensitive information and target vulnerable systems. They intentionally attack specific high-value targets.

+ TA - Threat Actors
  + A threat actor, also known as a malicious actor, is any person or organization that intentionally causes harm in the digital sphere. They exploit weaknesses in computers, networks and systems to carry out disruptive attacks on individuals or organizations.
  + Motivations for Threat Actors range from hacktivism to cyber espionage and financial gain:
    + Cybercriminals usually seeks monetary gain by retrieving/stealing data that they can sell to a 3rd party or by directly exploiting a victim through a ransomware attack or installation of crypto mining malware.
    + Insider threats may be selling information to competitors or comitting frauds. If they have a grudge against their company, they could attempt to compromise the network in retaliation. 
    + Nation-state threat actors are politically or nationalistically motivated. They primarily seek to improve their nation’s counter-intelligence but may have more disruptive goals as well, such as espionage, spreading disinformation and propaganda, and even interfering with key companies, leaders or infrastructure. 
    + Terrorists and hacktivists are also politically motivated but do not act at the state level. Hacktivists want to spread their individual ideas and beliefs while terrorists aim to spread mayhem and fear to accomplish their goals.

+ TI - Threat Intelligencee
  + Threat intelligence is data that is collected, processed, and analyzed to understand a threat actor’s motives, targets, and attack behaviors. Threat intelligence enables to make faster, more informed, data-backed security decisions and change behavior from reactive to proactive in the fight against threat actors.
  + Gathering actionable intelligence can be done from various sources including open-source intelligence (OSINT), network traffic analysis, and other security tools. Threat intelligence is evidence-based knowledge (e.g., context, mechanisms, indicators, implications and action-oriented advice) about existing or emerging menaces or hazards to assets.

+ CERT / CSIRT - Computer Emergency Response Team / Cyber Security Incident Response Team
  + A computer emergency response team (CERT) is an expert group that handles computer security incidents. Alternative names for such groups include cyber emergency response team, computer emergency readiness team, and Cyber Security Incident Response Team (CSIRT).
  + Although CSIRT and CERT are often used intertwined, there is a distinct difference between the two. The term CERT is typically reserved for the predominant computer security organisations authorised by government authorities, while a CSIRT can be the general incident response team in any organisation.

+ FIRST - Forum of Incident Response and Security Teams
  + FIRST is a global forum of incident response and security teams. They aim to improve cooperation between security teams on handling major cybersecurity incidents. FIRST is an association of incident response teams with global coverage.

+ SOC - Security Operation Center
  + A security operations center is a central function in an organization where security experts monitor, detect, analyze, respond to, and report security incidents. A SOC is typically staffed 24/7 by security analysts and IT engineers who use a variety of tools and techniques to detect, analyze, and respond to security threats. This helps ensure threats are contained and neutralized quickly, which in turn allows organizations to reduce their “breakout time” — the critical window between when an intruder compromises the first machine and when they can move laterally to other parts of the network.
  + The SOC team implements the organization’s overall cybersecurity strategy and acts as the central point of collaboration in coordinated efforts to monitor, assess, and defend against cyberattacks.

+ CFC - Cyber Fusion Center
  + A Cyber Fusion Center (CFC) can be thought of as an advanced or next-generation SOC.
  + The CFC employs a proactive approach to identifying threats and defending against them in a unified and timely manner. It fosters collaboration among various teams within an organization to support cybersecurity. This improves threat intelligence gathering, shortens the time it takes to respond to and stop an attack and reduces overall damage to the organization. These teams can include Security Operations, CSIRT, Threat Intelligence team, IT Operations, Fraud/Legal, and so on.

+ SOC Use Cases
  + SOC use cases are security incident detection rules applied to logs that trigger alerts. For each use case there should be a playbook or instructions on how to respond to them (i.e. steps to analyse and mitigate).
  + SOC use case development is a formalized mechanism for the selection and implementation of scenarios of cybersecurity incident detection rules, tools, and response measures. The end goal: build a repetitive process for detecting incidents and put down standardized response plans to various types of threats.

+ SOAR - Security Orchestration, Automation & Response solution
  + Software solution that enables security teams to integrate and coordinate separate tools into streamlined threat response workflows. SOAR's orchestration and automation capabilities allow it to serve as a central console for security incident response. Security analysts can use SOARs to investigate and resolve incidents without moving between multiple tools.
  + By integrating security tools and automating tasks, SOAR platforms can streamline common security workflows like case management, vulnerability management, and incident response. SOAR security solutions can automate low-level, time-consuming, repetitive tasks like opening and closing support tickets, event enrichment, and alert prioritization.
  
+ SIEM - Security Information & Event Management
  + A SIEM product collects information (raw logs and security alerts) from applications, systems and internal security tools (e.g. IPS/IDS, EDR, AV, WAF, Firewall, Proxy) aggregate it in a central log, and detect anomalies. They provide real-time analysis of logs and security alerts making them a vital component in the threat detection process.

+ EDR - Endpoint Detection and Response
  + EDR tools provide real-time monitoring and collection of endpoint data, allowing security teams to detect, investigate, and prevent potential threats. They are capable of identifying, analyzing and blocking suspicious activities on endpoints such as laptops, workstations, servers and mobile devices. They also provide threat hunting and response capabilities.

+ XDR - Extended Detection and Response
  + XDR integrate multiple security products into a cohesive security incident detection and response platform.

+ IDS/IPS - Intrusion Detection and Prevention Systems
  + Intrusion detection and prevention systems are critical components of a robust threat detection and response strategy. They monitor network traffic for suspicious activities and policy violations. Intrusion detection systems (IDS) analyze network traffic to detect potential threats and alert security teams, while intrusion prevention systems (IPS) can go a step further by automatically blocking or mitigating detected threats.

+ NGFW - Next Generation Firewall
  + NGFWs are sophisticated versions of traditional firewalls, equipped with advanced features like deep packet inspection, intrusion prevention systems, some anti virus hash matching, and the ability to incorporate external threat intelligence. 

+ WAF - Web Application Firewalls
  + Web Application Firewalls (WAFs) protect web applications by monitoring and filtering HTTP traffic between a web application and the Internet. They help detect and prevent web-based attacks such as cross-site scripting (XSS), SQL injection, and other threats such as those listed in the OWASP Top 10. 

+ Cloud Detection and Response Tools
  + Cloud detection and response (CDR) tools extend threat detection and response capabilities to cloud environments. They monitor and analyze access and other activities across various cloud services and infrastructure to detect potential security threats. They help in detecting misconfigurations, unauthorized access, and other threats specific to the cloud environment, and can often be part of the authentication and authorization for cloud services.  

+ TIPs - Threat Intelligence Platforms
  + They are a key technology in threat detection and response. They collect, aggregate, and analyze data from a variety of sources to provide actionable intelligence about current and potential threats. TIPs can help organizations to understand the threat landscape, identify trends, and prioritize their security efforts.
        
+ IoC - Indicator of Compromise
  + Indicator of compromise (IoC) in computer forensics is an artifact observed on a network or in an operating system that, with high confidence, indicates a computer intrusion. IOC-based detection methods are classified as static.
  + Typical IoCs are virus signatures and IP addresses, MD5 hashes of malware files, or URLs or domain names of botnet command and control servers.
  + After IoCs have been identified via a process of incident response and computer forensics, they can be used for early detection of future attack attempts using intrusion detection systems and antivirus software.
    
+ IoA - Indicator of Attacks
  + Indicators of Attack (IOAs) demonstrate the intentions behind a cyberattack and the techniques used by the threat actor to accomplish their objectives.
  + An IOA is any digital or physical evidence that a cyberattack is likely to occur or is occuring.
  + The following examples of IOAs are based on common cybercriminal behavior:
    + Public servers communicating with internal hosts. This could be indicative of data exfiltration and remote communications from criminal servers.
    + Connections via non-standard ports rather than port 80 or port 443.
    + Excessive SMTP traffic. Could be evidence of a compromised system being used to launch DDoS attacks or a data leakage.
    + Malware reinfection within a few minutes of removal. This could be indicative of an Advanced Persistent Threat.
    + Multiple user logins from different regions or one source towards numerous systems in a short period of time. This could be indicative of stolen user credentials and lateral movement.
    + Cleaning up logs after mutiple IT operations to leave no trace.
   
+ YARA rules
  + It is a pattern-matching framework used to identify and classify malware and other IT security threats / Indicators of Compromise (IOCs).
  + It provides an effective means to search for patterns of interest (such as IoCs) within multiple files, analyze them, and make informed decisions based on the results, making it an essential component of both network protection and endpoint security.
  + YARA is built into many malware scanners, including, but not limited to, ClamAV, Avast, ESET, Kaspersky, and VirusTotal; it is also featured in other popular types of IT security products such as Extended Detection and Response (EDR), Intrusion Detection and Prevention Systems (IDS/IPS), Security Information and Event Management (SIEM) solutions including AlienVault, and general threat intelligence platforms.  

+ SIGMA rules
  + It is a powerful tool that can be used for detection and malware threat hunting.
  + SIGMA rules are a type of open rule language that can be used to describe malicious activity and allow defenders to share detections (alerts, use cases) in a common language.
  + Much like YARA, or Snort Rules, SIGMA is another tool for the open sharing of detection, except focused on SIEM instead of files or network traffic.

--------
### X. Cybercrime Legislation Worldwide

#### 1. Cybercrime Legislation
  + Source/Website: https://unctad.org/page/cybercrime-legislation-worldwide
  + Cybercrime is a growing concern to countries at all levels of developments and affects both, buyers and sellers. The evolving cybercrime landscape and resulting skills gaps are a significant challenge for law enforcement agencies and prosecutors, especially for cross-border enforcement.
  + The UNCTAD Global Cyberlaw Tracker is the first ever global mapping of cyberlaws. It tracks the state of e-commerce legislation in the field of e-transactions, consumer protection, data protection/privacy and cybercrime adoption in the 194 UNCTAD member states. It indicates whether or not a given country has adopted legislation, or has a draft law pending adoption. In some instances where information about a country's legislation adoption was not readily available, 'no data' is indicated.
    
  + State of cybercrime legislation (December 2021)
     + 80% countries with legislation
     + 5% countries with draft legislation
     + 13% countries with no legislation
     + 1% countries with no data
       
  + While 156 countries (80 per cent) have enacted cybercrime legislation, the pattern varies by region:
     + Europe has the highest adoption rate (91 per cent)
     + Africa has the lowest adoption rate (72 per cent).

#### 2. Budapest Convention on Cybercrime (ETS No. 185)
  + Usefull links: https://www.coe.int/en/web/cybercrime/the-budapest-convention and https://www.coe.int/en/web/cybercrime/-/the-global-state-of-cybercrime-legislation-as-at-january-2023-
      
  + The Convention on Cybercrime, also known as the Budapest Convention on Cybercrime or the Budapest Convention, is the first international treaty seeking to address Internet and computer crime (cybercrime) harmonizing national laws, improving investigative techniques, and increasing cooperation among nations.
  + It was drawn up by the Council of Europe in Strasbourg, France, with the active participation of the Council of Europe's observer states Canada, Japan, the Philippines, South Africa and the United States.
    
  + The Convention aims principally at:
     + Harmonizing the domestic criminal substantive law elements of offenses and connected provisions in the area of cyber-crime
     + Providing for domestic criminal procedural law powers necessary for the investigation and prosecution of such offenses as well as other offenses committed by means of a computer system or evidence in relation to which is in electronic form
     + Setting up a fast and effective regime of international cooperation
       
  + The following offenses are defined by the Convention:
    + illegal access and illegal interception
    + data interference and system interference
    + misuse of devices
    + computer-related forgery
    + computer-related fraud
    + offenses related to child pornography
    + offenses related to copyright and neighboring rights
    
  + In 2024 there are currently 76 parties to the Budapest Convention and 20 countries have signed or been invited to accede.

#### 3. United Nations Convention against Cybercrime
  + Source/Website: https://www.unodc.org/unodc/en/cybercrime/convention/home.html
    
  + The United Nations Convention against Cybercrime was adopted by the General Assembly of the United Nations in December 2024 in New York. The Convention is the first comprehensive global treaty on this matter, which provides States with a range of measures to be undertaken to prevent and combat cybercrime. It also aims to strengthen international cooperation in sharing electronic evidence for serious crimes.
  + The Convention will be opened for signature in Ha Noi, Viet Nam, and remain open at UN Headquarters in New York, until 31 December 2026. Signature is typically a requirement for a State to proceed with ratification. The Convention will enter into force, and become legally binding, 90 days after 40 States have expressed their consent to be bound by the Convention through depositing their instruments of ratification, acceptance, approval or accession. 
    
  + Chapters of the United Nations Convention against Cybercrime
    + General provisions
      + The Convention unites States parties in a common purpose: to prevent and combat cybercrime, strengthen international cooperation, and promote technical assistance and capacity-building, in particular for developing countries. The chapter on general provisions forms the foundation for a comprehensive response against cybercrime and sets out the ground rules applicable to the entire Convention. 
    + Criminalization
      + The Convention’s chapter on criminalization requires that States parties establish a comprehensive framework targeting crimes committed through ICT systems.
    + Jurisdiction
      + The chapter on jurisdiction establishes clear and flexible rules to prevent criminals from exploiting jurisdictional gaps to escape punishment, while delineating the legal spheres that States parties can regulate.
    + Procedural measures and law enforcement
      + The chapter on procedural measures and law enforcement empowers States parties to address these challenges, adjusting traditional means and methods of investigation to the ICT environment. These measures enable the effective collection of electronic evidence while protecting human rights and supporting both domestic criminal proceedings and international cooperation.
    + International cooperation
      + The chapter on international cooperation therefore establishes a global framework that enables its Parties to assist each other in investigations, prosecutions, asset recovery, and judicial proceedings across borders.
    + Preventive measures
      + The chapter on preventive measures is designed to contribute to reducing and managing the risks and threats of cybercrime. Successfully preventing cybercrime requires active participation from and coordination of all stakeholders – governments, private sector, academia, civil society organizations, and the public as a whole.
    + Technical assistance and information exchange
      + The chapter on technical assistance and information exchange therefore establishes extensive measures for technical assistance, capacity-building and information exchange between States parties, with particular attention to developing countries' needs.
    + Mechanism of implementation
      + The chapter on the Mechanism of implementation therefore establishes the Conference of the States Parties to the Convention. The Conference serves as the primary mechanism to oversee the Convention’s implementation and improve the capacity of and cooperation between States parties to achieve the Convention’s objectives.
    + Final provisions
      + The chapter on final provisions includes the rules and modalities on how States may become parties to and withdraw from the Convention, on the entry into force of the Convention, its effects, related settlement of disputes, and potential amendment procedure and supplementation by protocols.
        

--------
### XI. Cybercrime and Threat Actors

#### 1. World Cybercrime Index (2024)
  + Sources/Websites: https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0297312 and https://www.ox.ac.uk/news/2024-04-10-world-first-cybercrime-index-ranks-countries-cybercrime-threat-level
    
  + Following three years of intensive research, an international team of researchers have compiled the first ever ‘World Cybercrime Index’, which identifies the globe’s key cybercrime hotspots by ranking the most significant sources of cybercrime at a national level (date: 2024).
    
  + The researchers say the location of cybercrimes has been hard to track previously because offenders often mask their physical locations by hiding behind fake profiles and technical protections. To collect data, they surveyed 92 leading cybercrime experts from around the world who are involved in cybercrime intelligence gathering and investigations.
    
  + The five major categories of cybercrime assessed by the study were:
     + Technical products/services (e.g. malware coding, botnet access, access to compromised systems, tool production).
     + Attacks and extortion (e.g. denial-of-service attacks, ransomware).
     + Data/identity theft (e.g. hacking, phishing, account compromises, credit card comprises).
     + Scams (e.g. advance fee fraud, business email compromise, online auction fraud).
     + Cashing out/money laundering (e.g. credit card fraud, money mules, illicit virtual currency platforms).
       
	```
	Top 20 countries ranked by their World Cybercrime Index (WCI) score

	Countries		WCI score
	---------------------------------
	1. Russia 		- 58.39
	2. Ukraine 		- 36.44
	3. China 		- 27.86
	4. United States 	- 25.01
	5. Nigeria 		- 21.28
	6. Romania 		- 14.83
	7. North Korea 		- 10.61
	8. United Kingdom 	- 9.01
	9. Brazil		- 8.93
	10. India		- 6.13
	11. Iran		- 4.78
	12. Belarus		- 3.874
	13. Ghana		- 3.58
	14. South Africa	- 2.58
	15. Moldova		- 2.57
	16. Israel 		- 2.51
	17. Poland		- 2.22
	18. Germany 		- 2.17
	19. Netherlands		- 1.92
	20. Latvia		- 1.68
	```
  
#### 2. Fighting cybercrime around the world (updated in 2026)

> European Cybercrime Centre (EC3 - Europol)
 + Website: https://www.europol.europa.eu/about-europol/european-cybercrime-centre-ec3

 + The European Cybercrime Centre (EC3) was set up by Europol to strengthen the law enforcement response to cybercrime in the EU and thus to help protect European citizens, businesses and governments from online crime. It offers operational, strategic, analytical and forensic support to Member States’ investigations.
 
 + Since its establishment in 2013, EC3 has made a significant contribution to the fight against cybercrime and it has been involved in many high-profile operations and hundreds of operational-support deployments. 
 
> Joint Cybercrime Action Taskforce (J-CAT)
 + Website: https://www.europol.europa.eu/how-we-work/services-support/operational-coordination-support/joint-cybercrime-action-taskforce 
 + The Joint Cybercrime Action Taskforce (J-CAT) was launched in September 2014. Located at Europol’s European Cybercrime Centre (EC3), it helps fighting cybercrime within and outside the EU.
 
  + J-CAT’s objective is to drive intelligence-led, coordinated action against key cybercrime threats and targets by facilitating the joint identification, prioritisation, preparation, initiation and execution of cross-border investigations and operations by its partners. It tackles:
     + cyber-dependent crimes;
     + transnational payment fraud;
     + online child sexual exploitation;
     + cross-crime cyber facilitators (e.g. bulletproof hosting, counter-antivirus services, criminal use of the dark web, etc.).

  + It consists of a standing operational team of cyber liaison officers from several EU Member States and non-EU cooperation partners, who are based in Europol headquarters and complemented with EC3 staff. The cyber liaison officers come from:
     + 13 EU Member States (Austria, Belgium, Czechia, Finland, France, Germany, Italy, the Netherlands, Romania, Poland, Sweden, Denmark and Spain, which is represented by two agencies: Policía Nacional and Guardia Civil);
     + 6 non-EU partner countries (Australia, Canada, Norway, Switzerland, the United Kingdom, and the United States, which is represented by four agencies: Federal Bureau of Investigation, Secret Service, Internal Revenue Service, and Homeland Security Investigations);
     + Europol’s European Cybercrime Centre (EC3).

  + Over the past decade, the J-CAT has been instrumental in numerous high-profile operations, such as:
     + Operation Eastwood (2026)
	   + Between 14 and 17 July 2026, coordinated by Europol and Eurojust, authorities from 12 countries conducted simultaneous actions against the members and infrastructure of the pro-Russian cybercrime network NoName057(16), with support from ENISA and seven additional countries.
	   + The actions led to multiple arrests and the disruption of an attack-infrastructure consisting of over one hundred computer systems worldwide, while a major part of the group's central server infrastructure was taken offline.
	 + Operation ALICE (2026)
       + A global operation led by German authorities and supported by Europol was launched against one of the largest networks of fraudulent platforms in the dark web named “Alice with Violence CP”.
       + 23 countries joined forces in 'Operation Alice,' which targeted the dark web platform operator who was running more than 373 000 fraudulent websites advertising child sexual abuse material (CSAM) and cybercrime-as-a-service (CaaS) offerings.
     + Operation LIGHTNING (2026)
       + Europol in collaboration with law enforcement agencies from Austria, France, the Netherlands, and the USA, alongside Eurojust, targeted the malicious proxy service ‘SocksEscort’, which allegedly compromised over 369 000 routers and Internet of Things devices in 163 countries, and offered ‘SocksEscort’ customers over 35 000 proxies in recent years.
       + Law enforcement agencies successfully took down and seized 34 domains as well as 23 servers located in seven countries. In addition, the United States froze a total of USD 3.5 million in cryptocurrency.
     + Operation TALENT (2025)
       + A Europol-supported operation, led by German authorities took down 2 largest cybercrime forums in the world.
       + The two platforms, 'Cracked' and 'Nulled', had more than 10 million users in total.
       + These sites worked as one-stop shops and were used not only for discussions on cybercrime but also as marketplaces for illegal goods and cybercrime-as-a-service, such as stolen data, malware or hacking tools.
       + Investigators estimate that suspects earned EUR 1 million in criminal profits.
     + Operation PHISHOFF (2025)
       + International investigation disrupted phishing-as-a-service platform LabHost.
       + LabHost facilitated the phishing of users of hundreds of financial institutions worldwide. For a monthly subscription, the platform provided phishing kits, infrastructure for hosting pages, interactive functionality for directly engaging with victims, and campaign overview services.
       + The investigation uncovered at least 40 000 phishing domains linked to LabHost, which had some 10 000 users worldwide.
     + Operation CRONOS (2024)
       + A global law‑enforcement operation that dismantled LockBit, widely considered the most prolific and destructive ransomware group, linked to billions of euros in damages worldwide.
       + The results of the operation were unprecedented: on top of seizing LockBit’s data leak site and affiliate panel, law enforcement agencies seized 34 servers operated by LockBit, closed 14,000 “rogue accounts” involved with data exfiltration or the group’s infrastructure” and froze 200 cryptocurrency accounts linked to LockBit and its affiliates.
     + Operation ENDGAME (2024-2025)
       + Largest ever operation against botnets. This operation adopted an international and comprehensive approach to address the growing threat of botnets being used as initial access points for ransomware and other malware.
       + This international operation shut down droppers including IcedID, SystemBC, Pikabot, Smokeloader and Bumblebee leading to four arrests and takedown of over 100 servers worldwide.
     + Operation AETHER (2023-2024)
       + A coordinated international law‑enforcement operation has resulted in the arrests of individuals linked to the Phobos and 8Base ransomware groups.
       + Threat intelligence identifies Phobos and 8Base as among the most active ransomware groups of 2024.
       + This complex international operation, supported by Europol and Eurojust, involved law enforcement agencies from 14 countries. While some countries focused on the investigation into Phobos, others targeted 8Base, with several participating in both.
     + Operation POWEROFF (2022)
       + Some fifty of the world’s biggest booter services, designed to enable users to launch crippling distributed denial-of-service (DDoS) against critical online infrastructure, have been taken down as part of an international crackdown against DDoS service providers.
       + Known as Operation Power Off, this operation saw law enforcement in the United States, the United Kingdom, the Netherlands, Poland and Germany take action against these types of attacks which can paralyse the internet.  
     + Operation Fifth-Element (2021)
       + A total of 12 individuals wreaking havoc across the world with ransomware attacks against critical infrastructure were targeted as the result of a law enforcement and judicial operation involving eight countries. More than 50 foreign investigators, including six Europol specialists, were deployed to Ukraine for the action day to assist the National Police with conducting jointly investigative measures.
       + These attacks are believed to have affected over 1800 victims in 71 countries. These cyber actors were known for specifically targeting large corporations, effectively bringing their business to a standstill.
  
#### 3.1. ENISA statistics regarding AI Powered Threats in 2026

  > The report is based on a curated collection of 277 records published between 16 March and 3 November 2026, covering incidents, campaigns, advisories, research and demonstrations. 
  + Source (2026) - https://www.enisa.europa.eu/sites/default/files/2026-12/ENISA_Technical_Advisory_Defending_Against_AI_Threats_draft.pdf

  + Most frequent mapped MITRE ATT&CK tactics observed in AI-powered attacks (277 curated records from 16 March to 3 November 2026)
    + Initial Access - 60,3%
	+ Execution - 33,2%
	+ Credential Access	- 25,3%
	+ Reconnaissance - 33,2%
	+ Exfiltration - 19,9%
	+ Collection - 17,3%
	+ Ressource Development - 16,6%
	+ Defense Evasion - 13%
	+ Impact - 9%
	+ Lateral Movement - 5,8%

  + Top 10 MITRE ATT&CK techniques observed in AI-powered attacks (277 curated records from 16 March to 3 November 2026)
    + T1059 - Command and Scripting Interpreter 	- 19,3% 
    + T1190 - Exploit Public-Facing Application   	- 15,8% 
    + T1566 - Phishing  							- 13% 
    + T1078 - Valid Accounts  						- 8,6%
    + T1552 - Unsecured Credentials  				- 8,6%
    + T1595 - Active Scanning  						- 7,5%
    + T1195.001 - Compromise Software Dependencies  - 6%
          		  and Development Tools
    + T1204 - User Execution       					- 5,7%
    + T1567 - Exfiltration Over Web Service			- 5,7%
    + T1552.001 - Credentials In Files				- 4%

   + Emergence of Agentic Offensive Frameworks (AOFs)
     + By June 2026, Agentic Offensive Frameworks (AOFs), combining autonomous LLM-powered agents, offensive tools and shared memory, had emerged as a growing cybersecurity concern.
	 + AOF capabilities vary depending on the underlying models, connected tools and operator-defined workflows. They use commercial or open-weight models to turn an operator’s goals into sequences of actions.  
	   They select tools, interpret results and try alternatives, allowing them to chain familiar attack techniques with less human intervention.
	   AOFs can shorten the time between finding a vulnerable system and acting on it, leaving defenders less time to respond.
	 + Public reporting points to growing operational use of AOFs in late 2026. AOF-assisted intrusions were observed from late August, followed by a reported increase in AI-assisted attacks across several sectors from September. 
	 + ARTEX, PentestCode and CyberStrikeAI were among the most widely used frameworks in publicly visible deployments.
	 + Focus on ARTEX
	   + Malicious adoption of ARTEX was documented shortly after its July 2026 release.  
	   + Reported ARTEX activity includes use by state-sponsored and financially motivated actors, with some attackers gaining privileged access within three hours of initial targeting. 
  
#### 3.2. ENISA Threat Landscape 2026

  > The 2026 edition of the ENISA Threat Landscape analysed 8257 incidents covering the period from 1 January 2025 to 31 December 2025.
  + Source (2026) - https://www.enisa.europa.eu/publications/enisa-threat-landscape-2026

  + Threat Overview
    + In the EU, 57% of analysed incidents were ideology driven while almost 30% were financially motivated.
    + Public administration remained the most targeted sector, accounting for 32% of cases. NIS2 Essential entities were affected in nearly 73% of incidents.
    + Phishing and exploited vulnerabilities remain two of the most common entry points.
    + DDoS attacks (51%) and unauthorised access (39%) continued to account for a large share of recorded activity targeting EU Member States and EU-based organisations.

  + Sectorial overview
    + Top 5 targeted sectors in the EU
      + Public administration (31,8%)
      + Business Services (8,5%)
      + Transport (8%)
      + Manufacturing (6,9%)
      + Finance / Banking (5,6%)
  	+ Public Administration remains the most targeted sector, accounting for almost 32% of all recorded events. The events primarily impacted central (35%) and local entities (34%).
    + The business sector is primarily impacted by unauthorised accesses (57%), followed by DDoS attacks (38%). Recorded unauthorised accesses included ransomware and data breaches.
      Hospitality, consultancy and broadcast media together accounted for 55% of events impacting this sector.
    + The transport sector remained largely impacted by DDoS claims (83%), nearly always ideology-driven. With repeated DDoS claims against operators of railways, metros and tramways services, railway accounts for 32% of incidents in the sector

  + Incident type in Cybercrime
    + 47,3% - Ransomware
      + This kind of attack continued disrupting operations, notably through data encryption. Fraud schemes, including business email compromises, payment diversions, scams and investment fraud, also remained widespread.
    + 36,0% - Data Breaches
      + Data breaches continued to affect organisations across multiple sectors, exposing personal, financial, and corporate information that could be further exploited in criminal operations.
    + 13,3% - Fraud / Impersonation
   
  + Hacktivist Activities
    + ENISA recorded 4 709 hacktivist claims against EU Member States, of which more than 89% involved low-impact DDoS, notably driven by the geopolitical context. Activities were driven by several groups, particularly pro-Russia NoName057(16).
    + Hacktivism remains relevant because it combines disruption and intrusion claims with a FIMI component that is directly linked to political and societal events. This ultimately creates reputational and operational pressure on public and private entities across the EU.
    + ENISA observed an increasing number of claims pertaining to the targeting of Operational Technology, notably by pro-Russia hacktivist groups. 

  + Outlook
    + Hacktivism will persist
      + Public and private organisations in EU Member States will continue to face hacktivist- associated threats, with periodic peaks, notably around high-visibility events and announcements by EU MSs and Union entities.
    + Stable cyberespionage activity
      + State-nexus intrusion sets, with a continued prevalence of Russia-nexus and China-nexus groups, are likely to maintain sustained activity, particularly targeting public administration and other high-value sectors.
    + Cybercrime remains a major threat
      + Cybercrime will highly likely remain one of the most impactful threats to business continuity. Extortion schemes and breaches will evolve, with displaced Ransomware-As-A-Service (RaaS) brands quickly replaced by emerging programmes, and an increasingly mature, fragmented and resilient ecosystem.
    + Convergence across threats
      + Operational practices across cybercriminal, hacktivist and State-nexus groups are likely to further converge, with similar vulnerabilities, platforms and toolsets used regardless of assessed objectives, complicating imputation and increasing the need to address common weaknesses.
    + Growing digital dependencies
      + Software suppliers, developers, managed service providers, cloud platforms and customer-service environments will remain high-value targets. Opportunities for threat groups to achieve broader impact through a single compromise are likely to increase.
    + AI = a force multiplier
      + AI is likely to further accelerate threat activity. While it will highly likely continue to primarily act as a force multiplier, 2026 may see an increased number of the kill chain’s phases being directly enabled by AI, with possible experimentation of Human-out- of-the-loop proof of concepts.

#### 3.3. ENISA Threat Landscape 2025

  > The 2025 edition of the ENISA Threat Landscape analysed 4875 incidents covering the period from 1 July 2024 to 30 June 2025.
  + Source (2025) - https://www.enisa.europa.eu/publications/enisa-threat-landscape-2025

  + Threat Overview
    + Top 5 targeted sectors in the EU
      + Public administration (38,2%)
      + Transport (7,5%)
      + Digital infrastructure and services (4,8%)
      + Finance (4,5%)
      + Manufacturing (2,9%)
    + Hacktivism dominates incident volume in the EU
      + It was mainly driven by low-impact DDoS campaigns targeting EU Member States’ organisations’websites, with only 2% of incidents leading to service disruption.
    + State-aligned operations against EU Member States organisations persist
      + State-aligned activities against EU Member States continued at a steady tempo, with state-nexus cyberespionage activities notably targeting the public administration sector, and Foreign Information Manipulation and Interference (FIMI) increasingly targeting EU audiences.
    + Ransomware remains the most impactful threat in the EU
      + The strains Akira and SafePay were among the most deployed, with a few incidents resulting in service disruptions.

  + Sectorial overview
  	+ 38.2% Public Administration Public Administration was identified as the most targeted sector in the EU (38.5%), dominated by low-impact DDoS (94.8%), with ransomware particularly aﬀecting municipalities.
    + The transport sector came in second (7.5%), with most reported incidents pertaining to air and logistics, with a particular focus on targeting the maritime sector displayed by state-nexus intrusion sets.
    + While reportedly less targeted (2.2%), digital infra- structure and services in the EU, including Digital Services Providers remain high-value targets, particularly in the frame of incidents leveraging cyber dependencies used as launchpads for follow-up attacks.

  + Tactics, Techniques and Procedures overview
  	+ Initial access vector - 60% Phishing
      + Phishing was the dominant intrusion applications vector, accounting for approx. 60% of cases, including malspam, vishing, and malvertising.
  	+ Initial access vector - 21.3% Vulnerability exploitation
      + Vulnerability exploitation represented 21.3% of initial access vectors, with 68% leading to malware deployment as a follow-up activity.
  	+ Mobile devices and Internet- exposed services and devices, particularly Operational Technology (OT) systems remain high value targets across all types of threats.
  	+ State-aligned intrusion sets and cybercriminal operators increasingly leverage AI for productivity and optimisation of their malicious activities.

  + Threat-centric overview
  	+ 79.4% Ideology driven
      + NoName057 was responsible for over 60% of claims, sustained by its DDoSia platform, with activity spikes pertaining to EU support to geopolitical events and national elections.
    + Despite a reported decrease of 11% compared to the previous ETL, ransomware remained the most impactful cybercrime tool. 
      Initial Access Brokers continued trading low-cost, high-volume VPN and RDP access.

#### 3.4. ENISA Threat Landscape 2024
 
  > The 2024 edition of the ENISA Threat Landscape covers the period from July 2023 to June 2022.
  + Source (2024) - https://www.enisa.europa.eu/publications/enisa-threat-landscape-2024

  + Most active ransomware strains (reporting period = July 2023 - June 2024)
    + Ransomware attacks target a broad spectrum of industries, with the Industrial and Manufacturing sector being the most frequent, high-impact victim, followed closely by Retail and Digital Service Providers.
    + In the global landscape during the reporting period, LockBit, CL0P and PLAY were some of the top ransomware strains used in RaaS (Ransomware as a Service) and extortion attacks in terms of victim organisations. The information has been derived by merging data collected from the leak sites associated with various extortion groups and supplementing it with Open-Source Intelligence (OSINT). 
      + TOP 3
        - LockBit - 936 potential victims
        - CL0P    - 391 potential victims
        - PLAY    - 346 potential victims
    + Note: On February 2024, authorities seized LockBit's infrastructure, recovered decryption keys for thousands of victims, and took control of its data leak site. 

  + Ransom demand VS. Ransom payment
    + An increasing number of organisations declare to pay ransom demands, signalling a growing resilience against these cyber-attacks. When payments are made, they often fall short of the initial amounts demanded, indicating that successful negotiation tactics were employed by victims. 
    + In early 2024, a Fortune 50 company paid a record-breaking $75 million ransom payment to the Dark Angels ransomware gang, according to a report by Zscaler ThreatLabz. This extraordinary incident underscores the immense financial risk posed by ransomware attacks and the potential for catastrophic consequences if organisations are unprepared.

  + Data breaches
    + Data threats in general and data breaches in particular are widening, targeting almost all organisations and populations.
    + Data breaches, particularly data exfiltration, are increasing in speed, with data exfiltrated in hours, not days. The median time in 45% of the cases for non-extortion attacks is less than a day.
    + According to IBM in its 'Cost of a Data Breach Report 2023':
      + the mean time to identify and contain breaches is stable at 277 days.
      + the average total cost of a data breach increased by 2.3% from USD 4.35 million in 2022 to USD 4.45 million in 2023.

  + Malware information stealers persist and evolve
    + Information stealers, a type of malware that pilfers sensitive data, continue to be a significant concern.
    + According to information from multiple sources and from data collected by ENISA itself, the most common information stealers throughout 2023 and 2024 were:
      + RedLine: a malware that steals saved credentials, autofill data and banking information appeared in 2020, and saw a wide distribution in different cyber-attacks. Most of the time, however, it was aimed against single users, as its functionality fits best for this purpose.
      + Raccoon Stealer: a password stealer and crypto stealer that targets autofill logs, cryptocurrency wallets. In its scope are browser autofill files, cookies and online banking credentials, on top of the ability to pluck cryptocurrency wallets.
      + Vidar: A trojan malware that can steal sensitive information via a computer. It offers a modular approach towards data stealing. It also performs self-destruction after successful data exfiltration.
      + ...

  + DDoS attacks
    + Distributed Denial of Service (DDoS) targets system and data availability and, though it is not a new threat (it celebrates its 25th anniversary in 2024), it plays a significant role in the cybersecurity threat landscape.
    + DDoS reached an average of 1,700 attacks per day according to Microsoft, and 13 million attacks worldwide. 
    + According to Gcore, attacks of unprecedented power were observed in 2023, with a 100% plus increase in the peaks of attack volume in the last three years, from 300Gbps in 2021 to 1.6Tbps in 2023. The attack duration varied from three minutes to nine hours with an average of about one hour. 
      

 #### 4. MITRE - List of Threat/Activity Groups

  + Groups are activity clusters that are tracked by a common name in the security community. Analysts track these clusters using various analytic methodologies and terms such as threat groups, activity groups, and threat actors. Some groups have multiple names associated with similar activities due to various organizations tracking similar activities by different names. Organizations' group definitions may partially overlap with groups designated by other organizations and may disagree on specific activity.

  + Groups are mapped to publicly reported technique use and original references are included. The information provided does not represent all possible technique use by Groups, but rather a subset that is available solely through open source reporting. Groups are also mapped to reported Software used and attributed Campaigns, and related techniques for each are tracked separately on their respective pages.

  + More than 160 suspected threat/activity groups have been listed in the following MITRE page: https://attack.mitre.org/groups/
  + For instance:
    + Suspected Russian threat actors
      + Allanite - https://attack.mitre.org/groups/G1000/
      + Ember Bear - https://attack.mitre.org/groups/G1003/
      + Gamaredon Group - https://attack.mitre.org/groups/G0047/
      + Saint Bear - https://attack.mitre.org/groups/G1031/
      + APT28 - https://attack.mitre.org/groups/G0007/
      + APT29 - https://attack.mitre.org/groups/G0016/
      + ...
    + Suspected Chinese threat actors
      + APT1 - https://attack.mitre.org/groups/G0006/
      + APT19 - https://attack.mitre.org/groups/G0073/
      + APT41 - https://attack.mitre.org/groups/G0096/
      + ...
    + Suspected North Korean threat actors
      + Lazarus Group - https://attack.mitre.org/groups/G0032/
      + APT38 - https://attack.mitre.org/groups/G0082/
      + ...
    + Suspected Iranian threat actors
      + Agrius - https://attack.mitre.org/groups/G1030/
      + APT33 - https://attack.mitre.org/groups/G0064/
      + ...

#### 5. List of Threat Actors (Source: CrowdStrike)

  + CrowdStrike has referenced numerous adversaries - https://www.crowdstrike.com/adversaries/
  + For instance:
    + eCrime groups
      + Hook Spider, Sinful Spider, Donut Spider, Squab Spider, Merchant Spider, Wandering Spider, Samba Spider, Lunar Spider, ...
    + Russian Federation
      + Primitive Bear, Renaissance Spider, Fancy Bear, Cozy Bear
    + China
      + Ethereal Panda, Cascade Panda, Envoy Panda, Horde Panda, Vanguard Panda, Wicked Panda, Vixen Panda, Vertigo Panda, Horde Panda
    + North Korea
      + Famous Chollima, Velvet Chollima, Labyrinth Chollima, Stardust Chollima, Labyrinth Chollima
    + India
      + Viceroy Tiger
    + Egypt
      + Watchful Sphinx
     
#### 6. List of Threat Actors, Malware family profiles and DIR research library (Source: Malpedia)

Malpedia is a free online service created and maintained by Fraunhofer FKIE, a German research institute. Its purpose is to help cybersecurity professionals quickly identify and analyze malware families by providing structured, curated information.

+ Inventory of Threat Actors - https://malpedia.caad.fkie.fraunhofer.de/actors
  + The Malpedia website provides a mapping of the threat actor groups tracked by the MISP Galaxy Project (https://misp-galaxy.org), augmented with the families covered in Malpedia.

+ Malware Family Profiles - https://malpedia.caad.fkie.fraunhofer.de/families  
  + Detailed descriptions of malware families
  + Associated threat actors
  + Aliases and naming variations
  + Indicators and context for investigations
    
+ Research Library - https://malpedia.caad.fkie.fraunhofer.de/library
  + A large, continuously updated library of malware‑related research articles
  + Entries from security companies, researchers, and blogs
  + Searchable by keyword, malware family, or actor


#### 7. Ransomware Watch

+ 'Ransomware.Live'
  + URL/Link - https://www.ransomware.live/about
  + Free resource for comprehensive information and updates on the ever-evolving landscape of ransomware.
  + It serves as a go-to platform for the latest insights, analysis, and news related to ransomware attacks, trends, and defense strategies.
  + It provides detailed reports on the latest ransomware variants, analysis of high-profile attacks, and practical advice on prevention, detection, and recovery.
  + The website has indexed 16968 victims from 234 ransomware groups and has 39 active parsers for 116 Ransomware group sites available. The database also contains 1740 cyberattacks published in the press.

+ 'RansomWatch'
  + URLs/Links
    + https://ransomwatch.telemetry.ltd
    + https://github.com/joshhighet/ransomwatch
  + The website trails the extortion sites used by ransomware groups and surfaces an aggregated feed of claims
  + It is currently crawling 492 sites belonging to 216 unique groups.
  + It has been running for 3 years, 4 months and 21 days and indexed 14877 posts.

