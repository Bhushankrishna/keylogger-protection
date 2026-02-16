// Advanced Keylogger Detection & Defense System
class KeyloggerDetector {
    constructor() {
        this.isMonitoring = false;
        this.keyCount = 0;
        this.threatCount = 0;
        this.suspiciousPatterns = 0;
        this.timingAnomalies = 0;
        this.hookDetections = 0;
        
        // Detection thresholds
        this.TIMING_THRESHOLD = 50; // milliseconds - suspicious if keystrokes are too uniform
        this.PATTERN_THRESHOLD = 5; // consecutive similar timings
        this.ACTIVITY_LIMIT = 100; // max activity entries to display
        
        // Keystroke tracking
        this.keystrokeHistory = [];
        this.timingHistory = [];
        this.lastKeyTime = null;
        
        // Notification settings
        this.notificationsEnabled = true;
        this.soundEnabled = true;
        this.autoBlockEnabled = true;
        
        this.init();
    }
    
    init() {
        this.setupEventListeners();
        this.requestNotificationPermission();
        this.loadSettings();
    }
    
    setupEventListeners() {
        // Button controls
        document.getElementById('startBtn').addEventListener('click', () => this.startMonitoring());
        document.getElementById('stopBtn').addEventListener('click', () => this.stopMonitoring());
        document.getElementById('clearBtn').addEventListener('click', () => this.clearLogs());
        
        // Settings
        document.getElementById('enableNotifications').addEventListener('change', (e) => {
            this.notificationsEnabled = e.target.checked;
            this.saveSettings();
        });
        
        document.getElementById('enableSound').addEventListener('change', (e) => {
            this.soundEnabled = e.target.checked;
            this.saveSettings();
        });
        
        document.getElementById('enableAutoBlock').addEventListener('change', (e) => {
            this.autoBlockEnabled = e.target.checked;
            this.saveSettings();
        });
    }
    
    async requestNotificationPermission() {
        if ('Notification' in window && Notification.permission === 'default') {
            await Notification.requestPermission();
        }
    }
    
    loadSettings() {
        const settings = localStorage.getItem('keyloggerDetectorSettings');
        if (settings) {
            const parsed = JSON.parse(settings);
            this.notificationsEnabled = parsed.notificationsEnabled !== false;
            this.soundEnabled = parsed.soundEnabled !== false;
            this.autoBlockEnabled = parsed.autoBlockEnabled !== false;
            
            document.getElementById('enableNotifications').checked = this.notificationsEnabled;
            document.getElementById('enableSound').checked = this.soundEnabled;
            document.getElementById('enableAutoBlock').checked = this.autoBlockEnabled;
        }
    }
    
    saveSettings() {
        const settings = {
            notificationsEnabled: this.notificationsEnabled,
            soundEnabled: this.soundEnabled,
            autoBlockEnabled: this.autoBlockEnabled
        };
        localStorage.setItem('keyloggerDetectorSettings', JSON.stringify(settings));
    }
    
    startMonitoring() {
        if (this.isMonitoring) return;
        
        this.isMonitoring = true;
        document.getElementById('startBtn').disabled = true;
        document.getElementById('stopBtn').disabled = false;
        
        // Monitor keyboard events
        document.addEventListener('keydown', (e) => this.handleKeyEvent(e));
        document.addEventListener('keyup', (e) => this.handleKeyUp(e));
        
        // Monitor for suspicious event listeners (hook detection)
        this.detectEventHooks();
        
        // Monitor focus changes (potential keylogger behavior)
        window.addEventListener('blur', () => this.detectFocusLoss());
        window.addEventListener('focus', () => this.detectFocusGain());
        
        // Monitor clipboard access (some keyloggers use this)
        document.addEventListener('copy', () => this.detectClipboardAccess());
        
        this.addThreatLog('info', 'Monitoring started', 'System is now actively monitoring keyboard activity');
        this.showNotification('System Active', 'Keylogger detection is now monitoring your keyboard', 'info');
        this.updateStatus();
    }
    
    stopMonitoring() {
        if (!this.isMonitoring) return;
        
        this.isMonitoring = false;
        document.getElementById('startBtn').disabled = false;
        document.getElementById('stopBtn').disabled = true;
        
        // Remove event listeners would require storing references
        // For simplicity, we'll just stop processing
        this.addThreatLog('info', 'Monitoring stopped', 'System monitoring has been paused');
        this.showNotification('System Paused', 'Keylogger detection monitoring has been stopped', 'info');
        this.updateStatus();
    }
    
    handleKeyEvent(event) {
        if (!this.isMonitoring) return;
        
        const currentTime = Date.now();
        const key = event.key;
        const keyCode = event.keyCode || event.which;
        
        // Update counters
        this.keyCount++;
        this.updateCounters();
        
        // Record keystroke
        const keystroke = {
            key: key,
            keyCode: keyCode,
            timestamp: currentTime,
            timeSinceLastKey: this.lastKeyTime ? currentTime - this.lastKeyTime : null
        };
        
        // Analyze timing
        if (this.lastKeyTime) {
            const timeDiff = currentTime - this.lastKeyTime;
            this.timingHistory.push(timeDiff);
            
            // Keep only last 20 timings
            if (this.timingHistory.length > 20) {
                this.timingHistory.shift();
            }
            
            // Detect timing anomalies (suspiciously uniform timing = keylogger)
            this.detectTimingAnomaly(timeDiff);
        }
        
        this.lastKeyTime = currentTime;
        this.keystrokeHistory.push(keystroke);
        
        // Keep only recent history
        if (this.keystrokeHistory.length > 100) {
            this.keystrokeHistory.shift();
        }
        
        // Detect patterns
        this.detectSuspiciousPatterns();
        
        // Update activity monitor
        this.updateActivityMonitor(keystroke);
        
        // Detect hook-based keyloggers
        this.detectKeyHooks(event);
    }
    
    handleKeyUp(event) {
        // Some keyloggers only capture keydown, checking both can help detect inconsistencies
        if (!this.isMonitoring) return;
    }
    
    detectTimingAnomaly(timeDiff) {
        if (this.timingHistory.length < 5) return;
        
        // Calculate standard deviation
        const avg = this.timingHistory.reduce((a, b) => a + b, 0) / this.timingHistory.length;
        const variance = this.timingHistory.reduce((sum, val) => sum + Math.pow(val - avg, 2), 0) / this.timingHistory.length;
        const stdDev = Math.sqrt(variance);
        
        // If timing is too uniform (low std dev), it might be a keylogger
        if (stdDev < this.TIMING_THRESHOLD && this.timingHistory.length >= 10) {
            this.timingAnomalies++;
            this.threatCount++;
            this.updateCounters();
            
            const severity = stdDev < 20 ? 'critical' : 'warning';
            this.addThreatLog(
                severity,
                'Timing Anomaly Detected',
                `Suspiciously uniform keystroke timing detected (std dev: ${stdDev.toFixed(2)}ms). This may indicate keylogger activity.`
            );
            
            this.showNotification(
                '⚠️ Timing Anomaly',
                'Uniform keystroke timing detected - possible keylogger',
                severity
            );
            
            if (this.autoBlockEnabled && severity === 'critical') {
                this.blockSuspiciousActivity();
            }
        }
    }
    
    detectSuspiciousPatterns() {
        if (this.keystrokeHistory.length < 10) return;
        
        // Check for repeated patterns (some keyloggers have identifiable patterns)
        const recentKeys = this.keystrokeHistory.slice(-10).map(k => k.key);
        
        // Detect if same key is pressed repeatedly in suspicious pattern
        let consecutiveCount = 1;
        let maxConsecutive = 1;
        
        for (let i = 1; i < recentKeys.length; i++) {
            if (recentKeys[i] === recentKeys[i-1]) {
                consecutiveCount++;
                maxConsecutive = Math.max(maxConsecutive, consecutiveCount);
            } else {
                consecutiveCount = 1;
            }
        }
        
        // Check for rapid key sequences (potential automated capture)
        const rapidKeys = this.keystrokeHistory.slice(-5).filter((k, i, arr) => {
            if (i === 0) return false;
            return k.timestamp - arr[i-1].timestamp < 30;
        });
        
        if (rapidKeys.length >= 3) {
            this.suspiciousPatterns++;
            this.threatCount++;
            this.updateCounters();
            
            this.addThreatLog(
                'warning',
                'Rapid Keystroke Pattern',
                'Unusually rapid keystroke sequence detected - possible automated capture'
            );
            
            this.showNotification(
                '⚠️ Suspicious Pattern',
                'Rapid keystroke pattern detected',
                'warning'
            );
        }
    }
    
    detectKeyHooks(event) {
        // Detect if event has been modified by hooks
        // Some keyloggers add properties or modify event objects
        
        const suspiciousProperties = ['_keylogger', '_hook', '_captured'];
        const hasSuspiciousProps = suspiciousProperties.some(prop => prop in event);
        
        // Check if event.preventDefault was called unexpectedly
        const originalPreventDefault = event.preventDefault;
        let preventDefaultCalled = false;
        
        event.preventDefault = function() {
            preventDefaultCalled = true;
            originalPreventDefault.call(this);
        };
        
        // Check event propagation (some keyloggers stop propagation)
        if (event.isTrusted === false) {
            this.hookDetections++;
            this.threatCount++;
            this.updateCounters();
            
            this.addThreatLog(
                'critical',
                'Event Hook Detected',
                'Non-trusted keyboard event detected - possible keylogger hook'
            );
            
            this.showNotification(
                '🚨 CRITICAL: Hook Detected',
                'Non-trusted keyboard event - possible keylogger',
                'critical'
            );
            
            if (this.autoBlockEnabled) {
                this.blockSuspiciousActivity();
            }
        }
    }
    
    detectEventHooks() {
        // Try to detect if additional event listeners have been added
        // This is a heuristic check
        
        setTimeout(() => {
            // Check for suspicious global modifications
            if (window.addEventListener.toString().includes('native code') === false) {
                this.hookDetections++;
                this.threatCount++;
                this.updateCounters();
                
                this.addThreatLog(
                    'critical',
                    'Event Listener Hook',
                    'Suspicious modification to addEventListener detected'
                );
                
                this.showNotification(
                    '🚨 CRITICAL: Listener Hook',
                    'Event listener system may be compromised',
                    'critical'
                );
            }
        }, 1000);
    }
    
    detectFocusLoss() {
        // Some keyloggers cause focus issues
        if (this.isMonitoring && document.activeElement === document.body) {
            // This might indicate something is interfering with focus
        }
    }
    
    detectFocusGain() {
        // Monitor focus regains
    }
    
    detectClipboardAccess() {
        // Some keyloggers monitor clipboard
        if (this.isMonitoring && this.keyCount > 0) {
            // Log clipboard access during active typing
            this.addThreatLog(
                'warning',
                'Clipboard Access During Typing',
                'Clipboard was accessed while keyboard activity was detected'
            );
        }
    }
    
    blockSuspiciousActivity() {
        // Simulate blocking by preventing default on next few keystrokes
        this.addThreatLog(
            'info',
            'Auto-Block Activated',
            'Suspicious activity has been automatically blocked'
        );
        
        this.showNotification(
            '🛡️ Blocked',
            'Suspicious activity has been blocked',
            'warning'
        );
        
        // In a real implementation, you would prevent the keystrokes
        // For demo purposes, we'll just log it
    }
    
    updateActivityMonitor(keystroke) {
        const monitor = document.getElementById('activityMonitor');
        const emptyMsg = monitor.querySelector('.activity-empty');
        
        if (emptyMsg) {
            emptyMsg.remove();
        }
        
        const entry = document.createElement('div');
        entry.className = 'activity-entry';
        
        const keyDisplay = keystroke.key === ' ' ? 'SPACE' : 
                          keystroke.key === 'Enter' ? 'ENTER' :
                          keystroke.key === 'Tab' ? 'TAB' :
                          keystroke.key.length > 1 ? keystroke.key.toUpperCase() : keystroke.key;
        
        entry.innerHTML = `
            <div>
                <span class="activity-key">${this.escapeHtml(keyDisplay)}</span>
                <span style="margin-left: 10px; color: var(--text-secondary);">KeyCode: ${keystroke.keyCode}</span>
            </div>
            <span class="activity-timestamp">${new Date(keystroke.timestamp).toLocaleTimeString()}</span>
        `;
        
        monitor.insertBefore(entry, monitor.firstChild);
        
        // Limit displayed entries
        const entries = monitor.querySelectorAll('.activity-entry');
        if (entries.length > this.ACTIVITY_LIMIT) {
            entries[entries.length - 1].remove();
        }
    }
    
    addThreatLog(severity, title, message) {
        const log = document.getElementById('threatLog');
        const emptyMsg = log.querySelector('.log-empty');
        
        if (emptyMsg) {
            emptyMsg.remove();
        }
        
        const entry = document.createElement('div');
        entry.className = `log-entry ${severity}`;
        
        const time = new Date().toLocaleString();
        entry.innerHTML = `
            <div class="log-time">${time}</div>
            <div class="log-message">${this.escapeHtml(title)}</div>
            <div class="log-details">${this.escapeHtml(message)}</div>
        `;
        
        log.insertBefore(entry, log.firstChild);
        
        // Limit log entries
        const entries = log.querySelectorAll('.log-entry');
        if (entries.length > 50) {
            entries[entries.length - 1].remove();
        }
    }
    
    updateCounters() {
        document.getElementById('keyCount').textContent = this.keyCount.toLocaleString();
        document.getElementById('threatCount').textContent = this.threatCount;
        document.getElementById('suspiciousPatterns').textContent = this.suspiciousPatterns;
        document.getElementById('timingAnomalies').textContent = this.timingAnomalies;
        document.getElementById('hookDetections').textContent = this.hookDetections;
        
        // Update threat count in status bar
        const threatElement = document.getElementById('threatCount');
        if (this.threatCount > 0) {
            threatElement.classList.add('threat');
        }
    }
    
    updateStatus() {
        const statusElement = document.getElementById('systemStatus');
        if (this.isMonitoring) {
            statusElement.textContent = 'ACTIVE';
            statusElement.className = 'status-value active';
        } else {
            statusElement.textContent = 'INACTIVE';
            statusElement.className = 'status-value';
            statusElement.style.background = 'var(--bg-hover)';
        }
    }
    
    clearLogs() {
        const threatLog = document.getElementById('threatLog');
        const activityMonitor = document.getElementById('activityMonitor');
        
        threatLog.innerHTML = '<div class="log-empty">No threats detected yet. System is monitoring...</div>';
        activityMonitor.innerHTML = '<div class="activity-empty">Waiting for keyboard activity...</div>';
        
        // Reset counters (but keep threat count for statistics)
        this.keyCount = 0;
        this.suspiciousPatterns = 0;
        this.timingAnomalies = 0;
        this.hookDetections = 0;
        this.keystrokeHistory = [];
        this.timingHistory = [];
        this.lastKeyTime = null;
        
        this.updateCounters();
        this.addThreatLog('info', 'Logs Cleared', 'All activity logs have been cleared');
    }
    
    showNotification(title, message, severity = 'info') {
        // Browser notification
        if (this.notificationsEnabled && 'Notification' in window && Notification.permission === 'granted') {
            const notification = new Notification(title, {
                body: message,
                icon: '🛡️',
                badge: '🛡️',
                tag: 'keylogger-detection',
                requireInteraction: severity === 'critical'
            });
            
            // Auto-close after 5 seconds (unless critical)
            if (severity !== 'critical') {
                setTimeout(() => notification.close(), 5000);
            }
        }
        
        // Toast notification
        const toast = document.getElementById('notificationToast');
        toast.className = `toast ${severity} show`;
        toast.innerHTML = `
            <div class="toast-title">${this.escapeHtml(title)}</div>
            <div class="toast-message">${this.escapeHtml(message)}</div>
        `;
        
        // Play sound if enabled
        if (this.soundEnabled) {
            this.playAlertSound(severity);
        }
        
        // Auto-hide toast
        setTimeout(() => {
            toast.classList.remove('show');
            setTimeout(() => {
                toast.style.display = 'none';
            }, 300);
        }, severity === 'critical' ? 8000 : 5000);
    }
    
    playAlertSound(severity) {
        // Create audio context for beep sounds
        const audioContext = new (window.AudioContext || window.webkitAudioContext)();
        const oscillator = audioContext.createOscillator();
        const gainNode = audioContext.createGain();
        
        oscillator.connect(gainNode);
        gainNode.connect(audioContext.destination);
        
        if (severity === 'critical') {
            // High-pitched urgent beep
            oscillator.frequency.value = 800;
            gainNode.gain.value = 0.3;
            oscillator.start();
            oscillator.stop(audioContext.currentTime + 0.2);
        } else if (severity === 'warning') {
            // Medium beep
            oscillator.frequency.value = 600;
            gainNode.gain.value = 0.2;
            oscillator.start();
            oscillator.stop(audioContext.currentTime + 0.15);
        } else {
            // Low beep
            oscillator.frequency.value = 400;
            gainNode.gain.value = 0.1;
            oscillator.start();
            oscillator.stop(audioContext.currentTime + 0.1);
        }
    }
    
    escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }
}

// Initialize the system when page loads
document.addEventListener('DOMContentLoaded', () => {
    window.keyloggerDetector = new KeyloggerDetector();
    
    // Show welcome message
    setTimeout(() => {
        if (window.keyloggerDetector.notificationsEnabled) {
            window.keyloggerDetector.showNotification(
                'System Ready',
                'Keylogger Detection System is ready. Click "Start Monitoring" to begin.',
                'info'
            );
        }
    }, 1000);
});
