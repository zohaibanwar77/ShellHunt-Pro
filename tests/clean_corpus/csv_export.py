import csv, sys
writer = csv.writer(sys.stdout)
writer.writerow(['id', 'name'])
writer.writerow([1, 'example'])
