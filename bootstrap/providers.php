<?php

use App\Providers\AppServiceProvider;
use App\Providers\FortifyServiceProvider;
use App\Providers\NodeServiceProvider;

return [
    // First: it picks the database before anything else can open one.
    NodeServiceProvider::class,
    AppServiceProvider::class,
    FortifyServiceProvider::class,
];
