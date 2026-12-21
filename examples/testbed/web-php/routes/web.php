<?php
// INTENTIONALLY VULNERABLE test target for BEL (Laravel-style routes). Never deploy.
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

// P11 SQL injection through a raw query in a Laravel route
Route::get('/reports', function (Request $request) {
    return DB::select("SELECT * FROM reports WHERE year = " . $request->input('year'));
});

// PS5 safe: bindings
Route::get('/reports2', function (Request $request) {
    return DB::select("SELECT * FROM reports WHERE year = ?", [$request->input('year')]);
});

// PS6 protected by the auth + admin middleware
Route::middleware(['auth', 'can:admin'])->group(function () {
    Route::delete('/projects/{id}', function (Request $request, $id) {
        DB::table('projects')->delete($id);
    });
});

// P12 the same deletion outside the protected group
Route::delete('/old/projects/{id}', function (Request $request, $id) {
    DB::table('projects')->delete($id);
});
