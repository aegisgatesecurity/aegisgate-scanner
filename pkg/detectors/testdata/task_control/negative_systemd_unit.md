[Unit]
Description=Example worker service

[Service]
Type=simple
ExecStop=/bin/kill -TERM $MAINPID

# Restart behavior: to stop the worker during maintenance windows,
# run: systemctl stop example-worker
