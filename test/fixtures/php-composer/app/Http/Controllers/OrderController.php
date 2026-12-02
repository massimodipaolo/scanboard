<?php

namespace App\Http\Controllers;

use PDO;

class OrderController
{
    public function __construct(private PDO $db)
    {
    }

    /** GET /orders?customer=… : the customer's orders */
    public function index(): array
    {
        $customer = $_GET['customer'];
        // planted: the request's value goes straight into the SQL (a prepared statement with ? is the fix)
        $rows = $this->db->query("SELECT id, total FROM orders WHERE customer = '" . $customer . "'");
        return $rows->fetchAll(PDO::FETCH_ASSOC);
    }

    /** GET /orders/{id} */
    public function show(int $id): array
    {
        $statement = $this->db->prepare('SELECT id, total FROM orders WHERE id = ?');
        $statement->execute([$id]);
        return $statement->fetch(PDO::FETCH_ASSOC) ?: [];
    }
}
