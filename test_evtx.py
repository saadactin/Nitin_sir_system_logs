#!/usr/bin/env python3
"""Test EVTX parsing"""

try:
    from Evtx.Evtx import Evtx as EvtxParser
    print("✓ Evtx import successful")
    
    # Try to open a sample EVTX file
    test_files = [
        r'C:\Windows\System32\winevt\Logs\System.evtx',
        r'C:\Windows\System32\winevt\Logs\Application.evtx'
    ]
    
    for test_file in test_files:
        try:
            print(f"Testing: {test_file}")
            with EvtxParser(test_file) as parser:
                print(f"✓ Opened {test_file}")
                record_count = 0
                for record in parser.records():
                    record_count += 1
                    if record_count == 1:
                        print("✓ First record structure:")
                        print(f"  Type: {type(record)}")
                        if hasattr(record, 'xml'):
                            print(f"  Has xml method: {callable(getattr(record, 'xml', None))}")
                        if hasattr(record, 'data'):
                            print(f"  Has data attribute: {hasattr(record, 'data')}")
                        print(f"  Available methods: {[m for m in dir(record) if not m.startswith('_')]}")
                    if record_count >= 5:  # Only test first few records
                        break
                print(f"✓ Processed {record_count} records from {test_file}")
                break  # Only test first successful file
        except PermissionError:
            print(f"✗ Permission denied for {test_file} (run as administrator)")
        except FileNotFoundError:
            print(f"✗ File not found: {test_file}")
        except Exception as e:
            print(f"✗ Error with {test_file}: {e}")

except Exception as e:
    print(f"✗ Error: {e}")