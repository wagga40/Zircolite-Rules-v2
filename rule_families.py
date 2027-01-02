"""Log source families, and the columns their rules read, in the rulesets/ directory."""

import re

from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation, FieldFunctionTransformation

FAMILIES = {
    "windows": "Windows event logs, with Sysmon or without",
    "linux": "Sysmon for Linux, auditd, and other Linux logs",
    "web": "Web servers, proxies, DNS, antivirus, firewalls, databases, and applications",
    "cloud": "Azure, Microsoft 365, AWS, Google Cloud, Okta, GitHub, Kubernetes, and other services",
    "network": "Zeek, intrusion detection, honeypots, and network appliances",
    "macos": "macOS process and file events",
}
CLOUD = {"aws", "azure", "bitbucket", "cloudflare", "gcp", "github", "gitlab", "google_workspace", "kubernetes", "m365",
         "okta", "onelogin", "salesforce", "snowflake"}
NETWORK = {"checkpoint", "cisco", "f5", "fortigate", "fortinet", "fortios", "huawei", "juniper", "opencanary",
           "palo_alto", "paloalto", "rpc_firewall", "suricata", "watchguard", "zeek"}
# Converted for rulesets/ only, in addition to the profiles a source publishes at the top level.
EXTRA_PROFILES = ("linux", "linux_sysmon", "other")
# The event Sysmon for Linux writes for each Sigma category it supports.
LINUX_SYSMON = {"process_creation": 1, "network_connection": 3, "process_termination": 5, "raw_access_thread": 9,
                "file_event": 11, "file_delete": 23}
LINUX_CHANNEL = "Linux-Sysmon/Operational"
# Categories of endpoint events, which every platform records in its own way.
ENDPOINT = {*LINUX_SYSMON, "dns_query", "file_access", "file_change", "file_rename", "image_load", "process_access",
            "registry_event", "registry_set"}
# Columns with an underscore that Zircolite's field mappings create.
MAPPED = {"Provider_Name", "Execution_ProcessID", "Execution_ThreadID"}


def family(logsource):
    product, category = logsource.get("product"), logsource.get("category")
    if product in ("windows", "linux", "macos"):
        return product
    if product in CLOUD:
        return "cloud"
    return "network" if product in NETWORK or category == "ids" else "web"


def column(field):
    """The column a field is read from.

    Zircolite names a column after the last part of a field's path, and keeps
    only its letters and digits. The path's parts are joined with underscores
    here, so `file.path` and `FilePath` can never share a column.
    """
    if field in MAPPED:
        return field
    return "_".join(filter(None, (re.sub(r"[^A-Za-z0-9]", "", part) for part in field.split("."))))


def naming(paths):
    """A pipeline that renames fields to columns and records each nested column's path in `paths`."""
    def rename(field):
        name = column(field)
        if "_" in name and name not in MAPPED:
            paths[name] = field
        return name
    return ProcessingPipeline(items=[ProcessingItem(FieldFunctionTransformation({}, rename), identifier="columns")])


def linux_sysmon_pipeline():
    return ProcessingPipeline(items=[ProcessingItem(
        AddConditionTransformation({"Channel": LINUX_CHANNEL, "EventID": event}),
        rule_conditions=[LogsourceCondition(category=category, product="linux")],
        identifier=f"linux_sysmon_{category}",
    ) for category, event in LINUX_SYSMON.items()])


def names_no_platform(logsource):
    """Whether an endpoint rule leaves its platform open, so that no mapping applies to it as written."""
    return logsource.get("product") in (None, "any") and logsource.get("category") in ENDPOINT


def extra_applicable(logsource, profile):
    """Whether a rule belongs to linux_sysmon or other."""
    product, category = logsource.product, logsource.category
    if profile == "linux_sysmon":
        return product == "linux" and category in LINUX_SYSMON and not logsource.service
    return product not in ("windows", "linux") and not names_no_platform({"product": product, "category": category})
