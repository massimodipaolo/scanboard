<?php

use App\Http\Controllers\OrderController;

// what a Laravel routes file looks like; this sample has no framework installed
return [
    ['GET', '/orders', [OrderController::class, 'index']],
    ['GET', '/orders/{id}', [OrderController::class, 'show']],
];
