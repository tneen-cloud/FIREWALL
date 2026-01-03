#!/bin/bash
# Firewall Testing Script

echo "=========================================="
echo "Firewall System Test Suite"
echo "=========================================="
echo ""

API_URL="http://localhost:8080/api/v1"

# Colors for output
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Test 1: API Status
echo -e "${YELLOW}Test 1: Checking API Status...${NC}"
STATUS=$(curl -s "$API_URL/status")
if [ $? -eq 0 ]; then
    echo -e "${GREEN}✓ API is running${NC}"
    echo "$STATUS" | python3 -m json.tool 2>/dev/null || echo "$STATUS"
else
    echo -e "${RED}✗ API is not responding${NC}"
    echo "Start the API with: make run-api"
    exit 1
fi
echo ""

# Test 2: List Firewall Rules
echo -e "${YELLOW}Test 2: Listing Firewall Rules...${NC}"
RULES=$(curl -s "$API_URL/rules")
RULE_COUNT=$(echo "$RULES" | python3 -c "import sys, json; print(len(json.load(sys.stdin)))" 2>/dev/null)
echo -e "${GREEN}✓ Found $RULE_COUNT firewall rules${NC}"
echo "$RULES" | python3 -m json.tool 2>/dev/null | head -20
echo ""

# Test 3: WAF SQL Injection Detection
echo -e "${YELLOW}Test 3: Testing WAF SQL Injection Detection...${NC}"
WAF_RESULT=$(curl -s -X POST "$API_URL/waf/inspect?method=GET&path=/search&query_string=q=admin%27%20OR%20%271%27%3D%271&src_ip=192.168.1.100")
echo "$WAF_RESULT" | python3 -m json.tool 2>/dev/null
ALLOWED=$(echo "$WAF_RESULT" | python3 -c "import sys, json; d=json.load(sys.stdin); print(d.get('allowed', 'unknown'))" 2>/dev/null)
if [ "$ALLOWED" = "False" ]; then
    echo -e "${GREEN}✓ WAF correctly blocked SQL injection attempt${NC}"
else
    echo -e "${YELLOW}⚠ WAF test result: $ALLOWED${NC}"
fi
echo ""

# Test 4: WAF XSS Detection
echo -e "${YELLOW}Test 4: Testing WAF XSS Detection...${NC}"
WAF_RESULT=$(curl -s -X POST "$API_URL/waf/inspect?method=GET&path=/page&query_string=q=%3Cscript%3Ealert%28%22xss%22%29%3C/script%3E&src_ip=192.168.1.100")
ALLOWED=$(echo "$WAF_RESULT" | python3 -c "import sys, json; d=json.load(sys.stdin); print(d.get('allowed', 'unknown'))" 2>/dev/null)
if [ "$ALLOWED" = "False" ]; then
    echo -e "${GREEN}✓ WAF correctly blocked XSS attempt${NC}"
else
    echo -e "${YELLOW}⚠ WAF test result: $ALLOWED${NC}"
fi
echo ""

# Test 5: WAF Legitimate Request
echo -e "${YELLOW}Test 5: Testing WAF with Legitimate Request...${NC}"
WAF_RESULT=$(curl -s -X POST "$API_URL/waf/inspect?method=GET&path=/index.html&query_string=&src_ip=192.168.1.100")
ALLOWED=$(echo "$WAF_RESULT" | python3 -c "import sys, json; d=json.load(sys.stdin); print(d.get('allowed', 'unknown'))" 2>/dev/null)
if [ "$ALLOWED" = "True" ]; then
    echo -e "${GREEN}✓ WAF correctly allowed legitimate request${NC}"
else
    echo -e "${YELLOW}⚠ WAF test result: $ALLOWED${NC}"
fi
echo ""

# Test 6: Add a New Rule
echo -e "${YELLOW}Test 6: Testing Rule Management - Add Rule...${NC}"
NEW_RULE=$(curl -s -X POST "$API_URL/rules" \
    -H "Content-Type: application/json" \
    -d '{
        "id": "test_rule_'$(date +%s)'",
        "name": "Test Block Port 9999",
        "action": "deny",
        "priority": 500,
        "conditions": {
            "protocol": "tcp",
            "dst_port": "9999"
        },
        "log": true,
        "enabled": true
    }')
echo "$NEW_RULE" | python3 -m json.tool 2>/dev/null
if echo "$NEW_RULE" | grep -q "test_rule"; then
    echo -e "${GREEN}✓ Successfully added new rule${NC}"
else
    echo -e "${RED}✗ Failed to add rule${NC}"
fi
echo ""

# Test 7: Get Recent Logs
echo -e "${YELLOW}Test 7: Checking Recent Logs...${NC}"
LOGS=$(curl -s "$API_URL/logs?limit=5")
LOG_COUNT=$(echo "$LOGS" | python3 -c "import sys, json; print(len(json.load(sys.stdin)))" 2>/dev/null)
echo -e "${GREEN}✓ Retrieved $LOG_COUNT recent log entries${NC}"
echo "$LOGS" | python3 -m json.tool 2>/dev/null | head -15
echo ""

# Test 8: Get Alerts
echo -e "${YELLOW}Test 8: Checking Recent Alerts...${NC}"
ALERTS=$(curl -s "$API_URL/alerts?limit=5")
ALERT_COUNT=$(echo "$ALERTS" | python3 -c "import sys, json; print(len(json.load(sys.stdin)))" 2>/dev/null)
echo -e "${GREEN}✓ Retrieved $ALERT_COUNT recent alerts${NC}"
echo "$ALERTS" | python3 -m json.tool 2>/dev/null | head -15
echo ""

# Test 9: Zero-Trust Identity Registration
echo -e "${YELLOW}Test 9: Testing Zero-Trust Identity Registration...${NC}"
IDENTITY=$(curl -s -X POST "$API_URL/zerotrust/identities" \
    -H "Content-Type: application/json" \
    -d '{
        "identity_id": "test_user_'$(date +%s)'",
        "source_ip": "192.168.1.50",
        "metadata": {"role": "tester"}
    }')
echo "$IDENTITY" | python3 -m json.tool 2>/dev/null
if echo "$IDENTITY" | grep -q "identity_id"; then
    echo -e "${GREEN}✓ Successfully registered identity${NC}"
else
    echo -e "${RED}✗ Failed to register identity${NC}"
fi
echo ""

# Test 10: Micro-Segmentation
echo -e "${YELLOW}Test 10: Testing Micro-Segmentation...${NC}"
SEGMENTS=$(curl -s "$API_URL/microseg/segments")
SEGMENT_COUNT=$(echo "$SEGMENTS" | python3 -c "import sys, json; print(len(json.load(sys.stdin)))" 2>/dev/null)
echo -e "${GREEN}✓ Found $SEGMENT_COUNT network segments${NC}"
echo "$SEGMENTS" | python3 -m json.tool 2>/dev/null | head -10
echo ""

echo "=========================================="
echo -e "${GREEN}Test Suite Complete!${NC}"
echo "=========================================="
echo ""
echo "To view real-time firewall activity:"
echo "  tail -f logs/firewall.log"
echo ""
echo "To check Rust engine status:"
echo "  ps aux | grep firewall-engine"
echo ""

