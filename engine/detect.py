from collections import Counter, defaultdict
from pathlib import Path
import ntpath
import re
import xml.etree.ElementTree as ET
from common import read, digest, powershell, row, report


def norm(name):
    return ntpath.normcase(ntpath.normpath(name))


def assess(allowed, name, sha):
    if not allowed:
        return 'Unknown', 'No reference profile for this application'
    if norm(name) not in allowed:
        return 'Review', 'Module path absent from reference'
    expected = allowed[norm(name)]
    if not sha or not expected:
        return 'Unknown', 'Missing SHA-256 evidence'
    if sha not in expected:
        return 'Review', 'Different SHA-256 at an approved path'
    return 'Match', 'Path and SHA-256 match reference'


def xml_events(data,timeline=False):
    if len(data) > 24*1024**2:
        raise ValueError('XML limit is 24 MiB')
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        text = data.decode('utf-16')
    else:
        text = data.decode('utf-8-sig')
    if '\0' in text or re.search(r'<!\s*(DOCTYPE|ENTITY)', text, re.I):
        raise ValueError('DTD, entity declarations and NUL are not allowed')
    root = ET.fromstring(text)
    for el in root.iter():
        el.tag = el.tag.rsplit('}',1)[-1]
    if root.tag not in ('Event','Events'):
        raise ValueError('Expected Windows Event or Events XML')
    events = []
    for e in ([root] if root.tag=='Event' else root.findall('Event')):
        provider = e.find('System/Provider')
        event_id=e.findtext('System/EventID')
        if provider is None or provider.get('Name')!='Microsoft-Windows-Sysmon' or event_id not in (('1','5','7') if timeline else ('7',)):
            continue
        fields = {}
        for node in e.findall('EventData/Data'):
            key = node.get('Name')
            if key in fields:
                raise ValueError('Duplicate event field')
            fields[key] = (node.text or '').strip()
        app, mod = fields.get('Image'),fields.get('ImageLoaded')
        if not app or (event_id=='7' and not mod):
            raise ValueError('Event 7 missing Image or ImageLoaded')
        hashes = [part.split('=',1)[1].lower() for part in fields.get('Hashes','').split(',')
                  if re.fullmatch(r'SHA256=[a-f0-9]{64}',part.strip(),re.I)]
        if len(hashes)>1:
            raise ValueError('Ambiguous SHA-256')
        when = e.find('System/TimeCreated')
        events.append(dict(application=app,module=mod or '',event_id=int(event_id),pid=fields.get('ProcessId'),
                           parent_guid=fields.get('ParentProcessGuid'),parent_image=fields.get('ParentImage'),fields=fields,
                           sha256=hashes[0].strip() if hashes else None,
                           process_guid=fields.get('ProcessGuid'),record_id=e.findtext('System/EventRecordID'),
                           machine=e.findtext('System/Computer'),utc=fields.get('UtcTime') or (when.get('SystemTime') if when is not None else None),
                           signature=fields.get('SignatureStatus'),signer=fields.get('Signature')))
        if len(events)>5000:
            raise ValueError('Select a smaller interval (limit 5000 ImageLoad events)')
    if not events:
        raise ValueError('No Sysmon Event ID 7 records')
    return events


def load_log(path,timeline=False):
    if Path(path).suffix.lower()=='.evtx':
        script = r"""$file=[IO.Path]::GetFullPath($env:TG_INPUT)
$q=[Diagnostics.Eventing.Reader.EventLogQuery]::new($file,[Diagnostics.Eventing.Reader.PathType]::FilePath,"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=7]]")
$r=[Diagnostics.Eventing.Reader.EventLogReader]::new($q)
$count=0
$chars=0
try {
    '<Events>'
    while ($null -ne ($e=$r.ReadEvent())) {
        try {
            $count++
            $xml=$e.ToXml()
            $chars+=$xml.Length
            if ($count -gt 5000 -or $chars -gt 24000000) {throw 'Reduce EVTX interval'}
            $xml
        } finally {$e.Dispose()}
    }
    '</Events>'
} finally {$r.Dispose()}"""
        if timeline:
            script=script.replace('and EventID=7','and (EventID=1 or EventID=5 or EventID=7)')
        raw=powershell(script,path)
    else:
        raw = read(path,24*1024**2)
    return xml_events(raw,timeline),digest(raw)


def telemetry(reference, observed):
    baseline, ref_digest = load_log(reference)
    events, obs_digest = load_log(observed)
    profiles = defaultdict(lambda:defaultdict(set))
    for e in baseline:
        values = profiles[((e['machine'] or '').casefold(),norm(e['application']))][norm(e['module'])]
        if e['sha256']:
            values.add(e['sha256'])
    rows = []
    for event in events:
        profile = profiles.get(((event['machine'] or '').casefold(),norm(event['application'])))
        state, reason = assess(profile,event['module'],event['sha256'])
        expected = sorted(profile.get(norm(event['module']),[])) if profile else []
        rows.append(row(state,ntpath.basename(event['module']),reason,dict(**event,expected_sha256=expected)))
    counts = Counter(r['status'] for r in rows)
    return report('Sysmon',Path(observed).name,f"{len(rows)} image loads · {counts['Review']} review · {counts['Unknown']} unknown",
                  rows, reference_xml_sha256=ref_digest, observation_xml_sha256=obs_digest,
                  reference_events=len(baseline), counts=dict(counts), source='Sysmon XML / EVTX export',
                  limitation='Reference uses computer name and process path. Missing computer names share one scope. Compare the same software version. Review is not a malware verdict.')
