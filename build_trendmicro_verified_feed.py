"""Build RSS from explicit, revision-bound product/CVE approvals."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import xml.etree.ElementTree as ET


def digest(mapping):
    canonical = json.dumps(mapping, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def key(advisory, mapping):
    return (advisory['AdvisoryKey'], mapping['Product'], mapping['CVE'])


def build(input_path, approvals_path, output_path):
    approvals = {}
    for entry in json.loads(approvals_path.read_text(encoding='utf-8')):
        identity = (entry['AdvisoryKey'], entry['Product'], entry['CVE'])
        if identity in approvals:
            raise ValueError(f'Duplicate approval: {identity}')
        approvals[identity] = entry

    rss = ET.Element('rss', version='2.0')
    channel = ET.SubElement(rss, 'channel')
    for field, value in {
        'title': 'Trend Micro Verified Advisories',
        'link': 'https://success.trendmicro.com/',
        'description': 'Manually reviewed product and CVE mappings',
    }.items():
        ET.SubElement(channel, field).text = value

    emitted = set()
    count = 0
    source = ET.parse(input_path)
    if source.getroot().tag != 'rss' or source.find('channel') is None:
        raise ValueError('Expected an RSS channel.')
    for item in source.findall('./channel/item'):
        advisory = json.loads(item.findtext('description'))
        selected = []
        for mapping in advisory['ProductCVEMappings']:
            identity = key(advisory, mapping)
            entry = approvals.get(identity)
            if not entry:
                continue
            fields_match = (
                entry['SourceURL'] == advisory['URL']
                and entry['LastUpdated'] == advisory['LastUpdated']
                and entry['MappingSHA256'] == digest(mapping)
            )
            if not fields_match:
                print(f'Review required for changed mapping: {identity}')
                continue
            if identity in emitted:
                raise ValueError(f'Duplicate source mapping: {identity}')
            reviewed = dict(entry['VerifiedMapping'])
            if reviewed['CVE'] != mapping['CVE'] or reviewed['Status'] != 'AFFECTED':
                raise ValueError(f'Invalid review record: {identity}')
            reviewed['ProductionEligible'] = True
            selected.append(reviewed)
            emitted.add(identity)
        if not selected:
            continue
        payload = {field: advisory[field] for field in (
            'Vendor', 'AdvisoryKey', 'Title', 'URL', 'OriginalPublishedDate', 'LastUpdated'
        )}
        payload.update(ProductionEligible=True, ProductCVEMappings=selected,
                       CVE=sorted({mapping['CVE'] for mapping in selected}))
        verified_item = ET.SubElement(channel, 'item')
        ET.SubElement(verified_item, 'title').text = payload['Title']
        for field in ('link', 'guid', 'pubDate'):
            node = item.find(field)
            if node is not None:
                verified_item.append(copy.deepcopy(node))
        ET.SubElement(verified_item, 'description').text = json.dumps(payload, ensure_ascii=False)
        count += 1

    for identity in sorted(approvals.keys() - emitted):
        print(f'Approval withheld or absent from input: {identity}')
    temporary = output_path.with_suffix('.tmp')
    ET.ElementTree(rss).write(temporary, encoding='utf-8', xml_declaration=True)
    temporary.replace(output_path)
    print(f'Published to local output: {count} advisories, {len(emitted)} mappings.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('review_rss', type=Path)
    parser.add_argument('approvals', type=Path)
    parser.add_argument('output_rss', type=Path)
    args = parser.parse_args()
    build(args.review_rss, args.approvals, args.output_rss)
