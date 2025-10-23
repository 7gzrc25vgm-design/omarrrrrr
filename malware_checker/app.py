from flask import Flask, render_template, request, redirect, url_for, session
import requests
import hashlib
import os

app = Flask(__name__)
app.secret_key = 'super_secret_key_2025_change_this'

# تأكد إن المجلد templates موجود
if not os.path.exists('templates'):
    print("خطأ: مجلد 'templates' مش موجود! أنشئه وحط فيه login.html و home.html")
    exit()

API_KEY = ''  # غيّر ده بـ API Key من VirusTotal

# صفحة تسجيل الدخول
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if request.form['username'] == 'admin' and request.form['password'] == 'password':
            session['logged_in'] = True
            return redirect(url_for('home'))
        else:
            return '<h2 style="color:red; text-align:center; margin-top:50px;">اسم المستخدم أو كلمة المرور غلط!</h2><a href="/login">رجوع</a>'
    return render_template('login.html')  # هنا render_template هيجيب الملف من templates


# الصفحة الرئيسية
@app.route('/')
def home():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    return render_template('home.html')  # من templates


# فحص الهاش أو الملف
@app.route('/check', methods=['POST'])
def check():
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    file_hash = None
    result_message = ""
    is_malicious = False
    malware_names = []

    # 1. رفع ملف
    if 'file' in request.files and request.files['file'].filename:
        file = request.files['file']
        hasher = hashlib.sha256()
        for chunk in iter(lambda: file.read(4096), b''):
            hasher.update(chunk)
        file_hash = hasher.hexdigest()

    # 2. إدخال هاش يدوي
    elif 'hash' in request.form and request.form['hash'].strip():
        file_hash = request.form['hash'].strip().lower()

    if not file_hash:
        result_message = "من فضلك أدخل هاش أو ارفع ملف."
    else:
        url = f''
        headers = {'x-apikey': API_KEY}
        try:
            response = requests.get(url, headers=headers, timeout=15)
            if response.status_code == 200:
                data = response.json()
                attrs = data['data']['attributes']
                stats = attrs.get('last_analysis_stats', {})
                malicious_count = stats.get('malicious', 0)

                if malicious_count > 0:
                    is_malicious = True
                    results = attrs.get('last_analysis_results', {})
                    for result in results.values():
                        if result.get('category') == 'malicious' and result.get('result'):
                            malware_names.append(result['result'])
                    malware_names = list(set(malware_names))
                    result_message = f"تم اكتشاف <strong>{malicious_count}</strong> برنامج خبيث"
                else:
                    result_message = "الملف آمن. لا يوجد تهديد."
            elif response.status_code == 404:
                result_message = "الهاش غير موجود في VirusTotal."
            else:
                result_message = f"خطأ: {response.status_code}"
        except:
            result_message = "فشل الاتصال بـ VirusTotal. تأكد من الـ API Key."

    # نتيجة أنيقة
    icon = "fa-skull-crossbones text-danger" if is_malicious else "fa-shield-alt text-success"
    card_class = "malicious" if is_malicious else "clean"
    malware_list = "<ul style='margin:10px 0; padding-right:20px;'>" + "".join([f"<li><strong>{n}</strong></li>" for n in malware_names[:10]]) + "</ul>" if malware_names else ""

    return f"""
    <!DOCTYPE html>
    <html lang="ar" dir="rtl">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>النتيجة</title>
        <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700&display=swap" rel="stylesheet">
        <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
        <link rel="stylesheet" href="{url_for('static', filename='style.css')}">
    </head>
    <body class="home-page">
        <div class="container">
            <header>
                <div class="logo"><i class="fas fa-shield-virus"></i><h1>Malware Checker</h1></div>
                <a href="/logout" class="btn-logout">خروج</a>
            </header>
            <div class="checker-card">
                <div class="result-card {card_class}">
                    <h3><i class="fas {icon}"></i> نتيجة الفحص</h3>
                    <p><strong>الهاش:</strong> <code>{file_hash or 'غير متوفر'}</code></p>
                    <p>{result_message}</p>
                    {malware_list}
                    <a href="/" class="btn-check" style="width:auto; padding:12px 30px; margin-top:15px; display:inline-block;">فحص آخر</a>
                </div>
            </div>
        </div>
    </body>
    </html>
    """


# تسجيل الخروج
@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))


# تشغيل التطبيق
if __name__ == '__main__':
    print("جاري تشغيل الموقع على http://127.0.0.1:5000")
    app.run(debug=True)