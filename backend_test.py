import requests
import sys
import json
import time
from datetime import datetime

class RealEstateAPITester:
    def __init__(self, base_url="https://token-property-hub.preview.emergentagent.com/api"):
        self.base_url = base_url
        self.tokens = {}  # Store tokens for different user roles
        self.test_data = {}  # Store test data like user IDs, property IDs
        self.tests_run = 0
        self.tests_passed = 0

    def log_test(self, name, success, details=""):
        """Log test results"""
        self.tests_run += 1
        if success:
            self.tests_passed += 1
            print(f"✅ {name}: PASSED {details}")
        else:
            print(f"❌ {name}: FAILED {details}")
        return success

    def make_request(self, method, endpoint, data=None, token=None, expected_status=None):
        """Make HTTP request with error handling"""
        url = f"{self.base_url}/{endpoint}"
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = f'Bearer {token}'

        try:
            if method == 'GET':
                response = requests.get(url, headers=headers)
            elif method == 'POST':
                response = requests.post(url, json=data, headers=headers)
            elif method == 'PUT':
                response = requests.put(url, json=data, headers=headers)
            elif method == 'DELETE':
                response = requests.delete(url, headers=headers)
            
            if expected_status and response.status_code != expected_status:
                return False, f"Expected status {expected_status}, got {response.status_code}", response
            
            return True, response.json() if response.status_code != 204 else {}, response
        except Exception as e:
            return False, f"Request error: {str(e)}", None

    def test_user_registration(self):
        """Test user registration for all roles"""
        print("\n🔧 Testing User Registration...")
        
        users = [
            {"name": "Admin User", "email": "admin@test.com", "password": "admin123", "role": "admin"},
            {"name": "Broker User", "email": "broker@test.com", "password": "broker123", "role": "broker"},
            {"name": "Client User", "email": "client@test.com", "password": "client123", "role": "client"}
        ]
        
        for user in users:
            success, response, _ = self.make_request('POST', 'auth/register', user, expected_status=200)
            if success and 'access_token' in response:
                self.tokens[user['role']] = response['access_token']
                self.test_data[f"{user['role']}_user"] = response['user']
                self.log_test(f"Register {user['role']}", True, f"Token received")
            else:
                self.log_test(f"Register {user['role']}", False, f"Response: {response}")

    def test_user_login(self):
        """Test user login for all roles"""
        print("\n🔧 Testing User Login...")
        
        credentials = [
            {"email": "admin@test.com", "password": "admin123", "role": "admin"},
            {"email": "broker@test.com", "password": "broker123", "role": "broker"},
            {"email": "client@test.com", "password": "client123", "role": "client"}
        ]
        
        for cred in credentials:
            success, response, _ = self.make_request('POST', 'auth/login', 
                                                   {"email": cred["email"], "password": cred["password"]}, 
                                                   expected_status=200)
            if success and 'access_token' in response:
                # Override token from registration test
                self.tokens[cred['role']] = response['access_token']
                self.log_test(f"Login {cred['role']}", True)
            else:
                self.log_test(f"Login {cred['role']}", False, f"Response: {response}")

    def test_auth_me(self):
        """Test auth/me endpoint for all roles"""
        print("\n🔧 Testing Auth Me...")
        
        for role in ['admin', 'broker', 'client']:
            if role in self.tokens:
                success, response, _ = self.make_request('GET', 'auth/me', token=self.tokens[role], expected_status=200)
                if success and response.get('role') == role:
                    self.log_test(f"Auth Me {role}", True)
                else:
                    self.log_test(f"Auth Me {role}", False, f"Response: {response}")
            else:
                self.log_test(f"Auth Me {role}", False, "No token available")

    def test_property_management(self):
        """Test property CRUD operations"""
        print("\n🔧 Testing Property Management...")
        
        if 'broker' not in self.tokens:
            self.log_test("Property Management", False, "No broker token available")
            return

        # Test property creation
        property_data = {
            "title": "Test Property for Booking",
            "description": "A beautiful test property for token booking system",
            "price": 5000000,
            "token_amount": 50000,
            "location": "Mumbai, Maharashtra",
            "image_url": "https://images.unsplash.com/photo-1706808849780-7a04fbac83ef?crop=entropy&cs=srgb&fm=jpg&q=85"
        }
        
        success, response, _ = self.make_request('POST', 'properties', property_data, 
                                               token=self.tokens['broker'], expected_status=200)
        if success and 'id' in response:
            self.test_data['property_id'] = response['id']
            self.log_test("Create Property", True, f"Property ID: {response['id']}")
        else:
            self.log_test("Create Property", False, f"Response: {response}")
            return

        # Test get all properties
        success, response, _ = self.make_request('GET', 'properties', token=self.tokens['client'], expected_status=200)
        if success and isinstance(response, list):
            self.log_test("Get All Properties", True, f"Found {len(response)} properties")
        else:
            self.log_test("Get All Properties", False, f"Response: {response}")

        # Test get specific property
        success, response, _ = self.make_request('GET', f'properties/{self.test_data["property_id"]}', 
                                               token=self.tokens['client'], expected_status=200)
        if success and response.get('id') == self.test_data["property_id"]:
            self.log_test("Get Property Details", True)
        else:
            self.log_test("Get Property Details", False, f"Response: {response}")

        # Test get broker properties
        broker_id = self.test_data['broker_user']['id']
        success, response, _ = self.make_request('GET', f'properties/broker/{broker_id}', 
                                               token=self.tokens['broker'], expected_status=200)
        if success and isinstance(response, list):
            self.log_test("Get Broker Properties", True, f"Found {len(response)} broker properties")
        else:
            self.log_test("Get Broker Properties", False, f"Response: {response}")

    def test_payment_flow(self):
        """Test payment creation and verification"""
        print("\n🔧 Testing Payment Flow...")
        
        if 'client' not in self.tokens or 'property_id' not in self.test_data:
            self.log_test("Payment Flow", False, "Missing client token or property ID")
            return

        # Test create payment order
        order_data = {
            "property_id": self.test_data['property_id'],
            "amount": 50000
        }
        
        success, response, _ = self.make_request('POST', 'payment/create-order', order_data,
                                               token=self.tokens['client'], expected_status=200)
        if success and 'order_id' in response:
            self.test_data['order_id'] = response['order_id']
            self.test_data['transaction_id'] = response['transaction_id']
            self.log_test("Create Payment Order", True, f"Order ID: {response['order_id']}")
            
            # Check if it's mock payment
            if response.get('mock'):
                self.log_test("Mock Payment Mode", True, "Using mock payment as expected")
        else:
            self.log_test("Create Payment Order", False, f"Response: {response}")
            return

        # Test payment verification (mock)
        verify_data = {
            "razorpay_order_id": self.test_data['order_id'],
            "razorpay_payment_id": f"pay_mock_{int(time.time())}",
            "razorpay_signature": "mock_signature",
            "property_id": self.test_data['property_id'],
            "transaction_id": self.test_data['transaction_id']
        }
        
        success, response, _ = self.make_request('POST', 'payment/verify', verify_data,
                                               token=self.tokens['client'], expected_status=200)
        if success and response.get('status') == 'success':
            self.log_test("Payment Verification", True)
        else:
            self.log_test("Payment Verification", False, f"Response: {response}")

    def test_transaction_management(self):
        """Test transaction endpoints"""
        print("\n🔧 Testing Transaction Management...")
        
        # Test get transactions for client
        if 'client' in self.tokens:
            success, response, _ = self.make_request('GET', 'transactions', token=self.tokens['client'], expected_status=200)
            if success and isinstance(response, list):
                self.log_test("Get Client Transactions", True, f"Found {len(response)} transactions")
            else:
                self.log_test("Get Client Transactions", False, f"Response: {response}")

        # Test get transactions for broker  
        if 'broker' in self.tokens:
            success, response, _ = self.make_request('GET', 'transactions', token=self.tokens['broker'], expected_status=200)
            if success and isinstance(response, list):
                self.log_test("Get Broker Transactions", True, f"Found {len(response)} transactions")
            else:
                self.log_test("Get Broker Transactions", False, f"Response: {response}")

        # Test get specific transaction
        if 'transaction_id' in self.test_data and 'client' in self.tokens:
            success, response, _ = self.make_request('GET', f'transactions/{self.test_data["transaction_id"]}', 
                                                   token=self.tokens['client'], expected_status=200)
            if success and response.get('id') == self.test_data['transaction_id']:
                self.log_test("Get Transaction Details", True)
            else:
                self.log_test("Get Transaction Details", False, f"Response: {response}")

    def test_admin_endpoints(self):
        """Test admin-only endpoints"""
        print("\n🔧 Testing Admin Endpoints...")
        
        if 'admin' not in self.tokens:
            self.log_test("Admin Endpoints", False, "No admin token available")
            return

        # Test analytics
        success, response, _ = self.make_request('GET', 'admin/analytics', token=self.tokens['admin'], expected_status=200)
        if success and 'total_properties' in response:
            self.log_test("Admin Analytics", True, f"Revenue: ₹{response.get('total_revenue', 0)}")
        else:
            self.log_test("Admin Analytics", False, f"Response: {response}")

        # Test get all users
        success, response, _ = self.make_request('GET', 'admin/users', token=self.tokens['admin'], expected_status=200)
        if success and isinstance(response, list):
            self.log_test("Get All Users", True, f"Found {len(response)} users")
        else:
            self.log_test("Get All Users", False, f"Response: {response}")

        # Test get brokers
        success, response, _ = self.make_request('GET', 'admin/brokers', token=self.tokens['admin'], expected_status=200)
        if success and isinstance(response, list):
            self.log_test("Get All Brokers", True, f"Found {len(response)} brokers")
        else:
            self.log_test("Get All Brokers", False, f"Response: {response}")

        # Test get clients
        success, response, _ = self.make_request('GET', 'admin/clients', token=self.tokens['admin'], expected_status=200)
        if success and isinstance(response, list):
            self.log_test("Get All Clients", True, f"Found {len(response)} clients")
        else:
            self.log_test("Get All Clients", False, f"Response: {response}")

    def test_role_based_access_control(self):
        """Test role-based access control"""
        print("\n🔧 Testing Role-Based Access Control...")
        
        # Test client trying to access admin endpoint (should fail)
        if 'client' in self.tokens:
            success, response, http_resp = self.make_request('GET', 'admin/analytics', token=self.tokens['client'])
            if not success or (http_resp and http_resp.status_code == 403):
                self.log_test("Client Access to Admin Endpoint", True, "Correctly blocked")
            else:
                self.log_test("Client Access to Admin Endpoint", False, "Should have been blocked")

        # Test client trying to create property (should fail)
        if 'client' in self.tokens:
            property_data = {
                "title": "Unauthorized Property",
                "description": "This should fail",
                "price": 1000000,
                "token_amount": 10000,
                "location": "Test Location",
                "image_url": "https://example.com/image.jpg"
            }
            success, response, http_resp = self.make_request('POST', 'properties', property_data, token=self.tokens['client'])
            if not success or (http_resp and http_resp.status_code == 403):
                self.log_test("Client Create Property", True, "Correctly blocked")
            else:
                self.log_test("Client Create Property", False, "Should have been blocked")

    def run_all_tests(self):
        """Run all tests in sequence"""
        print("🚀 Starting Digital Real Estate Token Management System API Tests")
        print(f"📍 Testing against: {self.base_url}")
        print("=" * 80)
        
        # Run tests in logical order
        self.test_user_registration()
        self.test_user_login()
        self.test_auth_me()
        self.test_property_management()
        self.test_payment_flow()
        self.test_transaction_management()
        self.test_admin_endpoints()
        self.test_role_based_access_control()
        
        # Final results
        print("\n" + "=" * 80)
        print(f"📊 TEST RESULTS: {self.tests_passed}/{self.tests_run} tests passed")
        success_rate = (self.tests_passed / self.tests_run * 100) if self.tests_run > 0 else 0
        print(f"📈 Success Rate: {success_rate:.1f}%")
        
        if success_rate >= 90:
            print("🎉 Excellent! API is working well")
        elif success_rate >= 75:
            print("✅ Good! Minor issues to address")
        else:
            print("⚠️  Needs attention! Multiple issues found")
        
        return self.tests_passed == self.tests_run

def main():
    tester = RealEstateAPITester()
    success = tester.run_all_tests()
    return 0 if success else 1

if __name__ == "__main__":
    sys.exit(main())