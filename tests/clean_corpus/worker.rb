require 'json'
data = JSON.parse(File.read('config.json'))
puts data['name']
