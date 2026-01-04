

#!/bin/bash

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo "Please run as root (use sudo)"
    exit 1
fi

# Install python3 and python env
apt install python3 python3-venv python3-dev python3-pip -y

#Installing logstash
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | gpg --dearmor -o /usr/share/keyrings/elastic-keyring.gpg
apt-get install apt-transport-https
echo "deb [signed-by=/usr/share/keyrings/elastic-keyring.gpg] https://artifacts.elastic.co/packages/9.x/apt stable main" | tee -a /etc/apt/sources.list.d/elastic-9.x.list
sudo apt update 
apt install logstash

#Create user and directory 
if ! id "robomaid" &>/dev/null; then
    useradd -m -s /bin/bash robomaid
    echo "Please set a password for robomaid user:"
    passwd robomaid
else
    echo "User robomaid already exists, skipping user creation"
fi

# Remove robomaid from sudo group if they are in it
if groups robomaid | grep -q "\bsudo\b"; then
    deluser robomaid sudo
    echo "Removed robomaid from sudo group"
else
    echo "robomaid is not in sudo group (as expected)"
fi

# Set proper permissions on home directory
chmod 700 /home/robomaid
chown robomaid:robomaid /home/robomaid

# Create security group
if ! getent group robomaidsecurity > /dev/null 2>&1; then
    groupadd robomaidsecurity
fi

# Create and configure log directory
mkdir -p /var/log/robomaidsecurity/
chown root:robomaidsecurity /var/log/robomaidsecurity/
chmod 770 /var/log/robomaidsecurity/

# Create and configure config directory
mkdir -p /etc/robomaidsecurity
chown root:robomaidsecurity /etc/robomaidsecurity
chmod 770 /etc/robomaidsecurity

# Add robomaid to security group
usermod -aG robomaidsecurity robomaid
usermod -aG robomaidsecurity logstash

# Create application directory and copy files
mkdir -p /home/robomaid/robomaidsecurity
cp -r * /home/robomaid/robomaidsecurity 2>/dev/null || {
    # If cp fails (e.g., trying to copy current directory), use a different approach
    CURRENT_DIR=$(pwd)
    rsync -av --exclude='.git' "$CURRENT_DIR/" /home/robomaid/robomaidsecurity/ 2>/dev/null || {
        echo "Warning: Could not copy all files. Please ensure install.sh is run from the project directory."
    }
}

# Set ownership of application directory (not entire home directory)
chown -R root:robomaidsecurity /home/robomaid/robomaidsecurity
chmod -R 750 /home/robomaid/robomaidsecurity

# Create subdirectories in log directory as robomaid user
su - robomaid -c "mkdir -p /var/log/robomaidsecurity/robots"
su - robomaid -c "mkdir -p /var/log/robomaidsecurity/detection"

# Create virtual environment and install requirements as robomaid user
su - robomaid << 'EOF'
cd ~/robomaidsecurity
# Remove existing venv if it exists
rm -rf ../venv
# Create a python virtual environment
python3 -m venv ../venv
# Activate and install the requirements for that env
source ../venv/bin/activate
pip3 install -r requirements.txt
python3 -m populator.fake_logs --fill y
# Add cronjob to run the log generator every 30 seconds
( crontab -l 2>/dev/null | grep -v 'populator.fake_logs --fill n' ; echo '*/1 * * * * cd ~/robomaidsecurity && ~/venv/bin/python3 -m populator.fake_logs --fill n' ) | crontab -
EOF

# Create cronjobs pointing to the scripts from the virtual environements
echo ""
echo ""
echo "You're credentials can be found in the file credentials.json"
echo ""
echo ""
echo "Nova intrusion detector is installed on you're OS. Bye :)"
echo ""
echo ""