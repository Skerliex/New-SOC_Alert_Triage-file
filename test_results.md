# Verification

The current suite passed 68 tests. Six evaluation tests check the metric formulas, undefined rates, grouping of duplicate inputs, model training, CSV contents, saved benchmark totals and the Streamlit page. The page test simulates the rerun button separately from the model test.

A full five-fold run on 2,830,743 flows produced 552,439 true positives, 5,207 false negatives, 4,435 false positives and 2,268,662 true negatives. Web Attack - XSS had the lowest recall with 26 detections in 652 flows. The saved benchmark in data/evaluation.json comes from a standalone Python run. Resource measurements in Streamlit will include the dashboard process.

## Earlier checks

The updated suite passed all 62 tests on Windows with Python 3.14. The 18 Splunk tests cover dashboard XML and counts, safe search links, CSV import, REST requests and response validation, duplicate prevention and simulated HTTP Event Collector requests. Streamlit AppTest checked navigation, the local web sign-in route, a PortScan preview, simulated delivery and a complete import using a simulated REST response and temporary database. The local API certificate failed validation before authentication. Authenticated live searches and indexing remain unverified.

The verification run checked all eight source files for record counts and 79 fields per line. It compared the first, middle and last records in each file with their indexed values. Tests cover the 15 label counts, ID boundaries, review overrides, additional imports, pagination, date and port filtering, and the difference between filtering a file and filtering its label.

A separate Streamlit AppTest session used a temporary database. It filtered PortScan flows, changed pages, searched for FRI-PS-001464, opened the 79 source fields, saved a review, attached the record to a case and generated a PDF. The dashboard then showed one true positive and 2,830,742 unreviewed records. Test reviews and reports are excluded from the distribution.

Nine dashboard tests cover totals, combined filters, missing results, review overrides and input validation. Browser checks covered desktop and narrow layouts, switching charts, the PortScan and port 80 filter (373 flows), opening FRI-PS-001464 in Alert Review, and navigating between all five sections.
