
from rest_framework.views import APIView
from django.http import JsonResponse
from .models import Inspection
from django.contrib.auth.decorators import login_required

from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator
import json
from rest_framework import viewsets, status
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from django_filters.rest_framework import DjangoFilterBackend
from .models import Inspection
from .serializers import InspectionSerializer, InspectionCreateSerializer
from rest_framework.response import Response
from rest_framework import status, generics
from .auth_serializers import CustomTokenObtainSerializer
from .serializers import UserCreateSerializer, UserSerializer, PasswordResetSerializer, PasswordResetConfirmSerializer
from .models import CustomUser
from django.contrib.auth.tokens import default_token_generator
from django.utils.http import urlsafe_base64_encode, urlsafe_base64_decode
from django.utils.encoding import force_bytes, force_str
from django.core.mail import send_mail
from django.conf import settings
from rest_framework.permissions import IsAuthenticated
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from django.contrib.auth.models import User
from django.db.models import Count, Q


# JWT Login
class CustomTokenObtainView(APIView):
    permission_classes = []
    def post(self, request):
        ser = CustomTokenObtainSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        return Response(ser.validated_data)

# List/Create users (super admin can create branch admins/inspectors)
class UserListCreateView(generics.ListCreateAPIView):
    queryset = CustomUser.objects.all()
    serializer_class = UserCreateSerializer
    permission_classes = [IsAuthenticated]

# Forgot password
class PasswordResetView(APIView):
    permission_classes = []
    def post(self, request):
        ser = PasswordResetSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        email = ser.validated_data['email']
        try:
            user = CustomUser.objects.get(email=email)
        except CustomUser.DoesNotExist:
            return Response({'detail': 'If that email exists, a reset link was sent.'})
        uid = urlsafe_base64_encode(force_bytes(user.pk))
        token = default_token_generator.make_token(user)
        reset_url = f"{settings.FRONTEND_URL}/reset-password?uid={uid}&token={token}"
        send_mail(
            subject='InvestTracker Password Reset',
            message=f'Click here to reset your password:\n\n{reset_url}',
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[user.email],
        )
        return Response({'detail': 'If that email exists, a reset link was sent.'})

# Confirm password reset
class PasswordResetConfirmView(APIView):
    permission_classes = []
    def post(self, request):
        ser = PasswordResetConfirmSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        uid = ser.validated_data['uid']
        token = ser.validated_data['token']
        new_password = ser.validated_data['new_password']
        try:
            uid_decoded = force_str(urlsafe_base64_decode(uid))
            user = CustomUser.objects.get(pk=uid_decoded)
        except Exception:
            return Response({'detail':'Invalid uid'}, status=status.HTTP_400_BAD_REQUEST)
        if not default_token_generator.check_token(user, token):
            return Response({'detail':'Invalid or expired token'}, status=status.HTTP_400_BAD_REQUEST)
        user.set_password(new_password)
        user.save()
        return Response({'detail':'Password reset successful'})

# -------------------- Role-based CRUD --------------------

# Admin creates Branch Admin
@api_view(['POST'])
def create_branch_admin(request):
    data = request.data
    data['role'] = 'branch_admin'
    serializer = UserCreateSerializer(data=data)
    if serializer.is_valid():
        serializer.save()
        return Response(serializer.data)
    return Response(serializer.errors, status=400)

# Admin lists Branch Admins
@api_view(['GET'])
def list_branch_admins(request):
    admins = CustomUser.objects.filter(role='branch_admin')
    serializer = UserSerializer(admins, many=True)
    return Response(serializer.data)

# Branch Admin creates Inspector
@api_view(['POST'])
def create_inspector(request):
    data = request.data
    data['role'] = 'inspector'
    serializer = UserCreateSerializer(data=data)
    if serializer.is_valid():
        serializer.save()
        return Response(serializer.data)
    return Response(serializer.errors, status=400)

# Branch Admin lists Inspectors in his branch
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def list_inspectors(request):
    # logged-in user থেকে branch_name নাও
    branch_name = request.user.branch_name

    # শুধু ওই branch এর inspectors filter করো
    inspectors = CustomUser.objects.filter(role='inspector', branch_name=branch_name)
    serializer = UserSerializer(inspectors, many=True)
    return Response(serializer.data)

# Update user (Branch Admin / Admin)
@api_view(['PUT'])
def update_user(request, user_id):
    try:
        user = CustomUser.objects.get(id=user_id)
    except CustomUser.DoesNotExist:
        return Response({"error":"User not found"}, status=404)
    serializer = UserCreateSerializer(user, data=request.data, partial=True)
    if serializer.is_valid():
        serializer.save()
        return Response(serializer.data)
    return Response(serializer.errors, status=400)

# Delete user (Branch Admin / Admin)
@api_view(['DELETE'])
def delete_user(request, user_id):
    try:
        user = CustomUser.objects.get(id=user_id)
    except CustomUser.DoesNotExist:
        return Response({"error": "User not found"}, status=404)
    user.delete()
    return Response({"message": "User deleted successfully"})

# Inspection ViewSet - EXISTING CODE (NO CHANGES)
class InspectionViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend]
    filterset_fields = ['investment_category', 'status', 'legal_status']
    
    def get_queryset(self):
        # Users can only see their own inspections
        return Inspection.objects.filter(inspector=self.request.user)
    
    def get_serializer_class(self):
        if self.action == 'create':
            return InspectionCreateSerializer
        return InspectionSerializer
    
    def perform_create(self, serializer):
        serializer.save(inspector=self.request.user)
    
    @action(detail=False, methods=['get'])
    def inspector_wise(self, request):
        # Get inspections grouped by inspector
        inspectors = CustomUser.objects.filter(
            inspections__isnull=False
        ).annotate(
            total_inspections=Count('inspections')
        ).values('id', 'user_name', 'email', 'total_inspections')
        
        return Response(inspectors)
    
    # NEW METHOD ADDED: Get inspection statistics for current inspector
    @action(detail=False, methods=['get'])
    def stats(self, request):
        """
        Get inspection statistics for the logged-in inspector
        """
        user = request.user
        
        try:
            # Get total inspections for this inspector
            total = Inspection.objects.filter(inspector=user).count()
            
            # Get counts by status
            pending = Inspection.objects.filter(
                inspector=user, 
                status='Pending'
            ).count()
            
            in_progress = Inspection.objects.filter(
                inspector=user, 
                status='In Progress'
            ).count()
            
            completed = Inspection.objects.filter(
                inspector=user, 
                status='Completed'
            ).count()
            
            approved = Inspection.objects.filter(
                inspector=user, 
                status='Approved'
            ).count()
            
            rejected = Inspection.objects.filter(
                inspector=user, 
                status='Rejected'
            ).count()
            
            stats_data = {
                'total': total,
                'pending': pending,
                'in_progress': in_progress,
                'completed': completed,
                'approved': approved,
                'rejected': rejected,
            }
            
            return Response(stats_data, status=status.HTTP_200_OK)
            
        except Exception as e:
            return Response(
                {'error': str(e)}, 
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )
    
    # NEW METHOD ADDED: Get inspections by status with filtering
    @action(detail=False, methods=['get'])
    def by_status(self, request):
        """
        Get inspections filtered by status for the logged-in inspector
        """
        user = request.user
        status_param = request.query_params.get('status', 'all')
        
        try:
            queryset = Inspection.objects.filter(inspector=user)
            
            # Filter by status if provided and not 'all'
            if status_param and status_param != 'all':
                queryset = queryset.filter(status=status_param)
            
            # Order by latest first
            queryset = queryset.order_by('-created_at')
            
            # Serialize the data
            serializer = InspectionSerializer(queryset, many=True)
            
            return Response(serializer.data, status=status.HTTP_200_OK)
            
        except Exception as e:
            return Response(
                {'error': str(e)}, 
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )
    
    # NEW METHOD ADDED: Update inspection status
    @action(detail=True, methods=['patch', 'put'])
    def update_status(self, request, pk=None):
        """
        Update inspection status
        """
        try:
            inspection = self.get_object()
            new_status = request.data.get('status')
            
            if not new_status:
                return Response(
                    {'error': 'Status is required'}, 
                    status=status.HTTP_400_BAD_REQUEST
                )
            
            # Validate status choice
            valid_statuses = dict(Inspection.STATUS_CHOICES).keys()
            if new_status not in valid_statuses:
                return Response(
                    {'error': f'Invalid status. Must be one of: {list(valid_statuses)}'}, 
                    status=status.HTTP_400_BAD_REQUEST
                )
            
            inspection.status = new_status
            inspection.save()
            
            serializer = self.get_serializer(inspection)
            return Response(serializer.data, status=status.HTTP_200_OK)
            
        except Inspection.DoesNotExist:
            return Response(
                {'error': 'Inspection not found'}, 
                status=status.HTTP_404_NOT_FOUND
            )
        except Exception as e:
            return Response(
                {'error': str(e)}, 
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )

############get number in admin dashboard

def inspection_stats(request):
    """Return inspection statistics for dashboard"""
    data = {
        "all": Inspection.objects.count(),
        "pending": Inspection.objects.filter(status="Pending").count(),
        "approved": Inspection.objects.filter(status="Approved").count(),
        "rejected": Inspection.objects.filter(status="Rejected").count(),
    }
    return JsonResponse(data)


@api_view(['GET'])
def branch_admin_stats(request):
    branch_name = request.GET.get('branch_name', '')  # read branch_name from query param
    if not branch_name:
        return Response({"error": "Branch name is required"}, status=400)
    
    inspections = Inspection.objects.filter(branch_name=branch_name)
    
    stats = {
        "all": inspections.count(),
        "pending": inspections.filter(status="Pending").count(),
        "approved": inspections.filter(status="Approved").count(),
        "rejected": inspections.filter(status="Rejected").count(),
    }
    return Response(stats)