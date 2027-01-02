<?php
add_action('wp_enqueue_scripts', function () {
    wp_enqueue_style('theme', get_stylesheet_uri());
});
add_theme_support('title-tag');
