#!/bin/bash

# Uninstall script for Nova Intrusion Detector
# This script reverses the operations performed by install.sh

echo "Starting uninstallation of Nova Intrusion Detector..."
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo "Please run as root (use sudo)"
    exit 1
fi

# Remove cronjobs for robomaid user (if they exist)
if id "robomaid" &>/dev/null; then
    echo "Removing cronjobs for robomaid user..."
    crontab -u robomaid -r 2>/dev/null || echo "No cronjobs found for robomaid user"
fi

# Remove virtual environment
if [ -d "/home/robomaid/venv" ]; then
    echo "Removing virtual environment..."
    rm -rf /home/robomaid/venv
fi

# Remove application directory
if [ -d "/home/robomaid/robomaidsecurity" ]; then
    echo "Removing application directory..."
    rm -rf /home/robomaid/robomaidsecurity
fi

# Remove log directories
if [ -d "/var/log/robomaidsecurity" ]; then
    echo "Removing log directories..."
    rm -rf /var/log/robomaidsecurity
fi

# Remove config directory
if [ -d "/etc/robomaidsecurity" ]; then
    echo "Removing config directory..."
    rm -rf /etc/robomaidsecurity
fi

# Remove user robomaid (this will also remove /home/robomaid)
if id "robomaid" &>/dev/null; then
    echo "Removing robomaid user..."
    userdel -r robomaid 2>/dev/null || {
        # If userdel fails, try to remove home directory manually
        if [ -d "/home/robomaid" ]; then
            rm -rf /home/robomaid
        fi
        userdel robomaid 2>/dev/null || echo "Warning: Could not fully remove robomaid user"
    }
fi

# Remove group robomaidsecurity
if getent group robomaidsecurity > /dev/null 2>&1; then
    echo "Removing robomaidsecurity group..."
    groupdel robomaidsecurity 2>/dev/null || echo "Warning: Could not remove robomaidsecurity group"
fi

# Remove Elasticsearch APT repository and GPG key if they exist
if [ -f /usr/share/keyrings/elastic-keyring.gpg ]; then
    echo "Removing Elasticsearch GPG key..."
    rm -f /usr/share/keyrings/elastic-keyring.gpg
fi

if [ -f /etc/apt/sources.list.d/elastic-9.x.list ]; then
    echo "Removing Elasticsearch APT repository..."
    rm -f /etc/apt/sources.list.d/elastic-9.x.list
fi

# Uninstall logstash if present
if dpkg -l | grep -q logstash; then
    echo "Uninstalling logstash..."
    apt-get remove --purge -y logstash
    apt-get autoremove -y
else
    echo "Logstash is not installed, skipping removal."
fi

# Optionally, remove apt-transport-https if not used by other software
if dpkg -l | grep -q apt-transport-https; then
    echo "You may want to remove apt-transport-https if it is not in use by other software."
fi


echo ""
echo "Uninstallation complete!"
echo "Note: Python packages (python3, python3-venv, etc.) were not removed as they may be used by other applications."
echo ""

