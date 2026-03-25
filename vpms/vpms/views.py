import random, re
from django.core.mail import send_mail
from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User
from django.contrib import messages
from django.http import HttpResponse
from django.contrib.auth.decorators import login_required


def home(request):
    return render(request, 'index.html')

def login_view(request):
    if request.method == "POST":
        username = request.POST.get('username')
        password = request.POST.get('password')

        user = authenticate(request, username=username, password=password)

        if user is not None:
            login(request, user)
            messages.success(request, "Login successful")
            return redirect('dashboard')   # change to your dashboard URL
        else:
            messages.error(request, "Invalid username or password")
    return render(request, 'login.html')


def signup_view(request):
    if request.method == "POST":
        fname = request.POST.get('fname')
        lname = request.POST.get('lname')
        username = request.POST.get('username')

        email = request.POST.get('email')
        password = request.POST.get('password')
        confirm_password = request.POST.get('confirm_password')

        # Validation Layer (important for UX + security)
        
        if len(password) < 8:
            messages.error(request, "Password must be at least 8 characters.")
            return redirect('signup')
        if not re.search(r'[A-Z]', password):
            messages.error(request, "Password needs at least one uppercase letter.")
            return redirect('signup')
        if not re.search(r'[0-9]', password):
            messages.error(request, "Password needs at least one number.")
            return redirect('signup')

        if password != confirm_password:
            messages.error(request, "Passwords do not match")
            return redirect('signup')

        if User.objects.filter(username=username).exists():
            messages.error(request, "Username already taken")
            return redirect('signup')

        if User.objects.filter(email=email).exists():
            messages.error(request, "Email already registered")
            return redirect('signup')

        # Create user
        user = User.objects.create_user(
            first_name=fname,
            last_name=lname,
            username=username,
            email=email,
            password=password
        )

        user.save()
        messages.success(request, "Account created successfully")

        return redirect('login')
    return render(request, 'signup.html')


def logout_view(request):
    logout(request)
    messages.success(request, "Logged out successfully")
    return redirect('home')

def dashboard_view(request):
    if not request.user.is_authenticated:
        return redirect('login')
    return render(request, 'user_dashboard.html')


def forgot_password_view(request):
    if request.method == 'POST':
        email = request.POST.get('email')

        if not email:
            return render(request, 'forgot_password.html', {'error': 'Email is required'})

        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            return render(request, 'forgot_password.html', {'error': 'Email not registered'})

        otp = str(random.randint(100000, 999999))

        request.session['reset_email'] = email
        request.session['otp'] = otp

        send_mail(
            'OTP for Password Reset',
            f'Your OTP is {otp}',
            'parking.manager.22@gmail.com',
            [email],
        )

        return redirect('verify_otp')

    return render(request, 'forgot_password.html')

def verify_otp(request):
    if request.method == 'POST':
        entered_otp = request.POST.get('otp')
        session_otp = request.session.get('otp')

        if not entered_otp:
            return render(request, 'verify_otp.html', {'error': 'Enter OTP'})

        if entered_otp == session_otp:
            return redirect('reset_password_view')
        else:
            return render(request, 'verify_otp.html', {'error': 'Invalid OTP'})

    return render(request, 'verify_otp.html')


def reset_password_view(request):
    if request.method == 'POST':
        password = request.POST.get('password')
        confirm = request.POST.get('confirm_password')

        if not password or not confirm:
            return render(request, 'reset_password.html', {'error': 'All fields required'})

        if len(password) < 8:
            messages.error(request, "Password must be at least 8 characters.")
            return redirect('reset_password')
        if not re.search(r'[A-Z]', password):
            messages.error(request, "Password needs at least one uppercase letter.")
            return redirect('reset_password')
        if not re.search(r'[0-9]', password):
            messages.error(request, "Password needs at least one number.")
            return redirect('reset_password')

        if password != confirm:
            return render(request, 'reset_password.html', {'error': 'Passwords do not match'})

        email = request.session.get('reset_email')

        user = User.objects.get(email=email)
        user.set_password(password)  # 🔐 still hashed
        user.save()

        # cleanup session
        request.session.flush()

        return redirect('login')

    return render(request, 'reset_password.html')

def admin_dashboard(request):
    pass