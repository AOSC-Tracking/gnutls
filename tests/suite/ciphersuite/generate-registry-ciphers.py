import csv

with open('tls-parameters-4.csv') as csv_file:
    csv_reader = csv.DictReader(csv_file)
    cipher_suites = []
    for row in csv_reader:
        if row['registry_id'] == 'tls-parameters-4' and \
           row['value'].startswith('0x') and len(row['value']) == 6:
            cipher_suites.append((row['value'][2:], row['description'], row['rfc_xref']))

with open('registry-ciphers.py', 'w') as py_file:
    py_file.write('registry_ciphersuites = {\n')
    for suite in cipher_suites:
        py_file.write(f"\t'{suite[0]}': '{suite[1]}',  # defined in {suite[2]}\n")
    py_file.write('}\n')
