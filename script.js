/**
 * LinkShield - Phishing Detection Engine (Heuristik)
 */

class PhishingDetector {
    constructor() {
        this.suspiciousTlds = [
            'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'monster', 'icu', 'buzz', 'best', 
            'casa', 'online', 'vip', 'work', 'bid', 'loan', 'men', 'stream', 'win', 'party'
        ];

        this.phishingKeywords = [
            'login', 'signin', 'verify', 'account', 'banking', 'secure', 'update', 'confirm',
            'support', 'gift', 'win', 'winner', 'prize', 'claim', 'bonus', 'free', 'money',
            'giveaway', 'validate', 'activity', 'protection', 'service', 'alert', 'limit',
            // Indonesian Keywords
            'hadiah', 'menang', 'menang-hadiah', 'klaim', 'pulsa', 'kuota', 'gratis', 'dana',
            'ojk', 'bi', 'bank', 'undian', 'pemenang', 'shopee-pay', 'go-pay', 'dana-kaget',
            'masuk', 'konfirmasi', 'perbarui', 'rekening', 'aktifkan'
        ];

        this.legitBrands = [
            'google.com', 'facebook.com', 'twitter.com', 'instagram.com', 'microsoft.com',
            'apple.com', 'amazon.com', 'netflix.com', 'paypal.com', 'banksas.com', 'bca.co.id',
            'mandiri.co.id', 'bni.co.id', 'bri.co.id', 'cimbniaga.co.id', 'tokopedia.com',
            'shopee.co.id', 'bukalapak.com', 'blibli.com', 'gojek.com', 'grab.com', 'whatsapp.com'
        ];
    }

    analyze(urlStr) {
        let score = 0; // 0 (Safe) to 100 (Extremely Dangerous)
        const reports = [];
        let url;

        try {
            url = new URL(urlStr);
        } catch (e) {
            return { error: "URL tidak valid. Pastikan menyertakan http:// atau https://" };
        }

        const hostname = url.hostname.toLowerCase();
        const pathname = url.pathname.toLowerCase();
        const fullUrl = urlStr.toLowerCase();

        // 1. Protocol Check
        if (url.protocol === 'http:') {
            score += 15;
            reports.push({
                type: 'warning',
                title: 'Koneksi Tidak Aman',
                desc: 'Situs ini menggunakan HTTP standar. Data yang Anda kirimkan tidak terenkripsi.',
                severity: 'medium'
            });
        }

        // 2. IP Address Check
        const ipRegex = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/;
        if (ipRegex.test(hostname)) {
            score += 40;
            reports.push({
                type: 'danger',
                title: 'Alamat IP Ditemukan',
                desc: 'Situs resmi jarang menggunakan alamat IP langsung sebagai domain. Ini adalah tanda bahaya utama.',
                severity: 'high'
            });
        }

        // 3. TLD Analysis
        const parts = hostname.split('.');
        const tld = parts[parts.length - 1];
        if (this.suspiciousTlds.includes(tld)) {
            score += 10;
            reports.push({
                type: 'warning',
                title: 'Domain Mencurigakan',
                desc: `Ekstensi domain .${tld} sering digunakan untuk aktivitas penipuan.`,
                severity: 'low'
            });
        }

        // 4. Subdomain Depth
        if (parts.length > 3) {
            score += 10;
            reports.push({
                type: 'warning',
                title: 'Subdomain Terlalu Banyak',
                desc: 'Banyak titik dalam domain seringkali digunakan untuk menyembunyikan nama domain asli (misal: login.microsoft.com.update.tk).',
                severity: 'medium'
            });
        }

        // 5. Special Characters in Domain
        if (hostname.includes('-') || hostname.includes('_')) {
            score += 5;
            reports.push({
                type: 'warning',
                title: 'Karakter Khusus dalam Domain',
                desc: 'Penggunaan tanda hubung atau garis bawah dalam domain sering digunakan untuk meniru nama brand asli.',
                severity: 'low'
            });
        }

        // 6. Keywords Detection
        const foundKeywords = this.phishingKeywords.filter(kw => fullUrl.includes(kw));
        if (foundKeywords.length > 0) {
            const weight = Math.min(foundKeywords.length * 5, 20);
            score += weight;
            reports.push({
                type: 'warning',
                title: 'Kata Kunci Mencurigakan',
                desc: `Ditemukan kata kunci yang sering digunakan dalam penipuan: ${foundKeywords.slice(0, 3).join(', ')}.`,
                severity: 'medium'
            });
        }

        // 7. Brand Mimicry (Simple implementation)
        for (const brand of this.legitBrands) {
            const brandOnly = brand.split('.')[0];
            // If the brand name is present but it's not the actual domain
            if (hostname.includes(brandOnly) && !hostname.endsWith(brand)) {
                score += 30;
                reports.push({
                    type: 'danger',
                    title: 'Kemungkinan Peniruan Brand',
                    desc: `Situs ini menyebutkan "${brandOnly}" tetapi bukan domain resmi ${brand}. Ini adalah taktik phishing umum.`,
                    severity: 'critical'
                });
                break;
            }
        }

        // 8. Long URL
        if (urlStr.length > 70) {
            score += 5;
            reports.push({
                type: 'warning',
                title: 'URL Sangat Panjang',
                desc: 'URL yang terlalu panjang sering digunakan untuk mengaburkan nama domain asli pada perangkat seluler.',
                severity: 'low'
            });
        }

        // Cap score at 100
        score = Math.min(score, 100);

        // Final result classification
        let status = 'Aman';
        let color = '#10B981'; // Green
        if (score > 60) {
            status = 'Sangat Berbahaya';
            color = '#EF4444'; // Red
        } else if (score > 30) {
            status = 'Mencurigakan';
            color = '#F59E0B'; // Amber
        }

        return {
            url: urlStr,
            score: score,
            status: status,
            color: color,
            reports: reports
        };
    }
}

// UI Handling
document.addEventListener('DOMContentLoaded', () => {
    const detector = new PhishingDetector();
    const input = document.getElementById('url-input');
    const btn = document.getElementById('scan-btn');
    const resultsArea = document.getElementById('results-area');
    const placeholder = document.getElementById('placeholder');

    btn.addEventListener('click', () => {
        const urlValue = input.value.trim();
        if (!urlValue) return;

        // Start scanning animation
        resultsArea.innerHTML = `
            <div class="scanning-container">
                <div class="scan-ring"></div>
                <p>Menganalisis tautan...</p>
            </div>
        `;
        placeholder.style.display = 'none';

        // Simulate delay for "deep scan" effect
        setTimeout(() => {
            const result = detector.analyze(urlValue);
            displayResult(result);
        }, 1500);
    });

    function displayResult(result) {
        // Trigger Flash Animation on the dedicated overlay
        const overlay = document.getElementById('flash-overlay');
        const msg = document.getElementById('flash-message');
        
        overlay.classList.remove('flash-danger', 'flash-success');
        // Force reflow
        void overlay.offsetWidth; 
        
        if (result.score > 30) {
            msg.textContent = 'BAHAYA!';
            overlay.classList.add('flash-danger');
        } else if (result.score <= 30) {
            msg.textContent = 'AMAN!';
            overlay.classList.add('flash-success');
        }

        if (result.error) {
            resultsArea.innerHTML = `
                <div class="error-card">
                    <i class="fas fa-exclamation-circle"></i>
                    <p>${result.error}</p>
                </div>
            `;
            return;
        }

        let reportsHtml = result.reports.map(rep => `
            <div class="report-item ${rep.type}">
                <div class="report-icon">
                    <i class="fas ${rep.type === 'danger' ? 'fa-biohazard' : 'fa-exclamation-triangle'}"></i>
                </div>
                <div class="report-content">
                    <h3>${rep.title}</h3>
                    <p>${rep.desc}</p>
                    <span class="severity-badge">${rep.severity === 'critical' ? 'Kritis' : rep.severity === 'high' ? 'Tinggi' : rep.severity === 'medium' ? 'Sedang' : 'Rendah'}</span>
                </div>
            </div>
        `).join('');

        if (result.reports.length === 0) {
            reportsHtml = `
                <div class="no-issues">
                    <i class="fas fa-check-circle"></i>
                    <p>Tidak ditemukan tanda-tanda mencurigakan berdasarkan analisis heuristik kami.</p>
                </div>
            `;
        }

        resultsArea.innerHTML = `
            <div class="result-card fade-in">
                <div class="result-header">
                    <div class="score-circle" style="--score: ${result.score * 3.6}deg; --color: ${result.color}">
                        <div class="score-inner">
                            <span class="score-value">${result.score}/100</span>
                        </div>
                    </div>
                    <div class="status-box">
                        <span class="status-label">Status Keamanan:</span>
                        <h2 style="color: ${result.color}">${result.status}</h2>
                        <p class="analyzed-url">${result.url}</p>
                    </div>
                </div>
                <div class="reports-container">
                    ${reportsHtml}
                </div>
                <div class="disclaimer">
                    <p><strong>Catatan:</strong> Hasil ini berdasarkan analisis pola URL secara otomatis. Selalu berhati-hati sebelum memasukkan data pribadi di situs apa pun.</p>
                </div>
            </div>
        `;

        // Cleanup flash classes after animation (0.6s * 5 = 3s approx)
        setTimeout(() => {
            overlay.classList.remove('flash-danger', 'flash-success');
            msg.textContent = '';
        }, 3500);
    }
});
