# Sigma to Splunk (SPL) Automation Project

This repository contains my project for automating the conversion of **Sigma rules** into **Splunk SPL queries**.  
The goal of this work was to eliminate repetitive manual efforts and enable automated rule execution in Splunk through Python scripting.

---

## Project Objective
To design and implement a Python-based automation that:  
- Reads multiple Sigma rules  
- Converts each rule into Splunk SPL queries  
- Executes the queries via Splunk’s REST API  
- Saves the results into CSV files for reporting  

---

## Methodology
- **Flowchart Design**: The workflow was visualized step by step, showing the conversion from Sigma to SPL and the execution in Splunk.  
- **Python Automation**:  
  - `sigma_to_spl()` → Converts Sigma rule into SPL query  
  - `splunk_login()` → Authenticates to Splunk REST API  
  - `run_search()` → Executes the SPL query on Splunk  
  - `save_csv()` → Stores the results into CSV format  
- **Loop Execution**: Ensures all rules in the Sigma ruleset are automatically processed.  

---

## Repository Content
- `Sigma-to-SPL.docx` → Project documentation (detailed methodology and explanations)  
- `sigma_to_spl.py` → Python automation script  
- `README.md` → Project overview and instructions  

---

## Key Outcomes
- Achieved **automation** in rule conversion and execution.  
- Reduced **manual workload** and improved repeatability.  
- Created a **reusable framework** for future Blue Team detection engineering use cases.
