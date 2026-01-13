<?php
declare(strict_types=1);
session_start();

/* =========================
   CSRF TOKEN VALIDATION
========================= */
if (
    !isset($_POST['csrf_token'], $_SESSION['csrf_token']) ||
    !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])
) {
    http_response_code(403);
    exit('Invalid request.');
}

/* =========================
   HONEYPOT CHECK
========================= */
if (!empty($_POST['company'])) {
    exit; // Silent fail for bots
}

/* =========================
   INPUT SANITIZATION
========================= */
function clean_input(string $value): string {
    return trim(strip_tags($value));
}

$firstName = clean_input($_POST['first_name'] ?? '');
$lastName  = clean_input($_POST['last_name'] ?? '');
$company   = clean_input($_POST['company'] ?? '');
$email     = clean_input($_POST['email'] ?? '');
$phone     = clean_input($_POST['phone'] ?? '');
$address   = clean_input($_POST['address'] ?? '');
$preferred = clean_input($_POST['preferred_contact'] ?? '');
$message   = clean_input($_POST['message'] ?? '');

/* =========================
   VALIDATION
========================= */
if (
    empty($message) ||
    empty($email) 
) {
    exit('Required fields are missing.');
}

if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    exit('Invalid email address.');
}

/* =========================
   EMAIL CONSTRUCTION
========================= */
$to = 'john.sands@ardnet.com';
$subject = 'New Contact Form Submission';

$body = "
New contact form submission:

Name: {$firstName} {$lastName}
Company: {$company}
Email: {$email}
Phone: {$phone}
Address: {$address}
Preferred Contact Method: {$preferred}

Message:
{$message}
";

$headers = [
    'From' => 'no-reply@ardnet.com',
    'Reply-To' => $email,
    'Content-Type' => 'text/plain; charset=UTF-8',
    'X-Mailer' => 'PHP/' . phpversion()
];

/* =========================
   SEND EMAIL
========================= */
$mailSent = mail(
    $to,
    $subject,
    $body,
    implode("\r\n", array_map(
        fn($k, $v) => "$k: $v",
        array_keys($headers),
        $headers
    ))
);

if (!$mailSent) {
    http_response_code(500);
    exit('Message could not be sent.');
}

/* =========================
   SUCCESS RESPONSE
========================= */
echo 'Thank you. Your message has been sent.';
