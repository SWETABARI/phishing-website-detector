document.addEventListener('DOMContentLoaded', () => {
    const scanBtn = document.getElementById('scan-btn');
    const urlInput = document.getElementById('url-input');
    const resultContainer = document.getElementById('result-container');
    const resultStatus = document.getElementById('result-status');
    const riskScoreDisplay = document.getElementById('risk-score');
    const ruleMatches = document.getElementById('rule-matches');
    const actionContainer = document.getElementById('action-container');
    const continueLink = document.getElementById('continue-link');

    // Model definitions based on advanced heuristics and phishing indicators
    const rules = [
        {
            id: 'ip-address',
            name: 'Uses IP Address instead of Domain Name',
            test: (url) => {
                const ipPattern = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/;
                return ipPattern.test(url);
            },
            weight: 80
        },
        {
            id: 'length',
            name: 'Suspiciously long URL (>75 chars) to hide true domain',
            test: (url) => url.length > 75,
            weight: 30
        },
        {
            id: 'at-symbol',
            name: 'Contains "@" symbol (Browser ignores preceding chars)',
            test: (url) => url.includes('@'),
            weight: 90
        },
        {
            id: 'subdomains',
            name: 'Multiple Subdomains (Deep domain tree)',
            test: (url) => {
                try {
                    const hostname = new URL(url).hostname;
                    return hostname.split('.').length > 4; // e.g. a.b.c.example.com
                } catch {
                    // if it's not a valid URL strictly but has many dots
                    return (url.match(/\./g) || []).length > 4;
                }
            },
            weight: 40
        },
        {
            id: 'hyphens',
            name: 'Prefix/Suffix used in domain (Hyphens)',
            test: (url) => {
                try {
                    const hostname = new URL(url).hostname;
                    return hostname.includes('-');
                } catch {
                    return url.includes('-');
                }
            },
            weight: 20
        },
        {
            id: 'http',
            name: 'Uses unsecured HTTP protocol',
            test: (url) => url.startsWith('http://'),
            weight: 50
        },
        {
            id: 'phishing-keywords',
            name: 'Contains suspicious keywords (login, verify, secure, etc.)',
            test: (url) => {
                const keywords = ['login', 'verify', 'update', 'secure', 'account', 'banking', 'support', 'auth', 'billing'];
                return keywords.some(kw => url.toLowerCase().includes(kw));
            },
            weight: 60
        },
        {
            id: 'suspicious-tld',
            name: 'Suspicious Top-Level Domain (.xyz, .top, .pw, etc.)',
            test: (url) => {
                const tlds = ['.xyz', '.top', '.pw', '.cc', '.club', '.tk', '.ml', '.ga', '.cf', '.gq'];
                try {
                    const hostname = new URL(url).hostname;
                    return tlds.some(tld => hostname.endsWith(tld));
                } catch {
                    return tlds.some(tld => url.includes(tld));
                }
            },
            weight: 70
        }
    ];

    scanBtn.addEventListener('click', () => {
        let url = urlInput.value.trim();
        
        if (!url) {
            alert('Please enter a URL to scan.');
            return;
        }

        // Add protocol if missing to ensure URL parsing doesn't completely fail
        if (!url.startsWith('http://') && !url.startsWith('https://')) {
            url = 'https://' + url;
        }

        resultContainer.classList.remove('hidden');
        ruleMatches.innerHTML = '';
        
        let totalRiskScore = 0;
        let matchedRulesCount = 0;

        rules.forEach(rule => {
            const isMatch = rule.test(url);
            const li = document.createElement('li');
            
            if (isMatch) {
                totalRiskScore += rule.weight;
                matchedRulesCount++;
                li.className = 'match';
                li.textContent = `Triggered: ${rule.name}`;
            } else {
                li.className = 'pass';
                li.textContent = `Passed: ${rule.name}`;
            }
            
            ruleMatches.appendChild(li);
        });

        // Cap risk score at 100
        const finalScore = Math.min(totalRiskScore, 100);

        resultContainer.className = 'hidden'; // reset classes
        // force reflow
        void resultContainer.offsetWidth; 
        
        resultContainer.classList.remove('hidden');

        riskScoreDisplay.textContent = `Risk: ${finalScore}%`;

        if (finalScore >= 60) {
            resultContainer.classList.add('danger');
            resultStatus.textContent = 'High Risk - Likely Phishing!';
            resultStatus.style.color = '#ff0055';
            actionContainer.classList.add('hidden');
        } else if (finalScore >= 20) {
            resultContainer.classList.add('warning');
            resultStatus.textContent = 'Suspicious - Proceed with Caution';
            resultStatus.style.color = '#ffaa00';
            actionContainer.classList.add('hidden');
        } else {
            resultContainer.classList.add('safe');
            resultStatus.textContent = 'Looks Safe';
            resultStatus.style.color = '#00ff88';
            actionContainer.classList.remove('hidden');
            continueLink.href = url;
        }
    });

    // Handle enter key
    urlInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') {
            scanBtn.click();
        }
    });
});
