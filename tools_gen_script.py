#!/usr/bin/env python3
import sys
print('/* generated from scripts/AcdsReport.java - run `make av_script.h` after editing it */')
print('static const char ACDS_REPORT_JAVA[] =')
for l in open(sys.argv[1]).read().split('\n'):
    print('"%s\\n"' % l.replace('\\','\\\\').replace('"','\\"'))
print(';')
